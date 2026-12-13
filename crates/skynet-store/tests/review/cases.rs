// 23c5e8f 审查回归，按 review_ 过滤。
use super::*;

#[test]
fn review_drill_down_without_hostname() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    s.insert_flows(&[flow(1, DAY0, "app", None, 100)]).unwrap();
    let stat = s
        .query_stats(&StatsQuery {
            from: None,
            to: None,
            group_by: StatsGroup::Host,
            app: None,
            limit: 10,
        })
        .unwrap()
        .remove(0);
    let page = s
        .query_flows(&FlowQuery {
            group: Some(skynet_ipc::FlowGroup {
                group_by: StatsGroup::Host,
                key: stat.key.clone(),
            }),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, stat.flows, "host group key {}", stat.key);
}

#[test]
fn review_fulltext_with_time_range() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    let rows = (0..50001)
        .map(|i| {
            let mut r = http(DAY0 + i, "example.org", "/reviewmarker");
            if i < 50000 {
                r.path.push_str("/fifty");
            }
            if i < 49999 {
                r.path.push_str("/lower");
            }
            if i == 0 {
                r.path.push_str("/登录");
                r.method = "POST".into();
                r.status = 201;
            }
            r
        })
        .collect();
    s.insert_http(rows, true).unwrap();
    let mut q = HttpQuery {
        from: Some(DAY0),
        to: Some(DAY0 + 1),
        ..Default::default()
    };
    assert_eq!(s.query_http(&q).unwrap().total, 1);
    q.text = Some("reviewmarker".into());
    assert_eq!(
        s.query_http(&q).unwrap().total,
        1,
        "oldest row matched time and text"
    );
    for (word, expected) in [("lower", 49999), ("fifty", 50000), ("reviewmarker", 50001)] {
        let page = s
            .query_http(&HttpQuery {
                text: Some(word.into()),
                offset: 49998,
                limit: 5,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, expected);
        assert_eq!(page.rows.len(), expected as usize - 49998);
        assert_eq!(page.rows.last().unwrap().ts, DAY0);
    }
    let page = s
        .query_http(&HttpQuery {
            text: Some("reviewmarker 登录".into()),
            app: Some("curl".into()),
            method: Some("post".into()),
            status: Some(201),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.rows[0].ts, DAY0);
}

#[test]
fn exact_groups_match_totals_across_archive_and_hot_rows() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    let mut a = flow(1, DAY0, "foo", Some("example.org"), 101);
    a.app.publisher = None;
    a.remote_ip = "192.0.2.1".into();
    a.state = FlowState::Interrupted;
    let mut b = flow(2, DAY0 + MS_PER_DAY, "foobar", Some("sub.example.org"), 102);
    b.remote_ip = "192.0.2.10".into();
    b.protocol = Protocol::Udp;
    b.protocol_number = 17;
    let mut c = flow(3, DAY0 + MS_PER_DAY + 1, "foo", None, 103);
    c.app.publisher = None;
    c.remote_ip = a.remote_ip.clone();
    let rows = [
        a,
        b,
        c,
        flow(4, DAY0 + 1, "exclude", None, 104),
        flow(5, DAY0 + 2 * MS_PER_DAY, "foo", None, 105),
    ];
    s.insert_flows(&rows).unwrap();
    s.archive_flows_before(day_index(DAY0) + 1).unwrap();
    s.retry_flows(&rows).unwrap();
    assert_eq!(s.query_flows(&FlowQuery::default()).unwrap().total, 5);
    let from = Some(DAY0);
    let to = Some(DAY0 + 2 * MS_PER_DAY);
    for group_by in [
        StatsGroup::Host,
        StatsGroup::RemoteIp,
        StatsGroup::RemotePort,
        StatsGroup::Publisher,
        StatsGroup::App,
    ] {
        let groups = s
            .query_stats(&StatsQuery {
                from,
                to,
                group_by,
                app: Some("foo".into()),
                limit: 100,
            })
            .unwrap();
        assert_eq!(groups.iter().map(|row| row.flows).sum::<u64>(), 3);
        for row in groups {
            let page = s
                .query_flows(&FlowQuery {
                    from,
                    to,
                    app: Some("foo".into()),
                    group: Some(skynet_ipc::FlowGroup {
                        group_by,
                        key: row.key,
                    }),
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(page.total, row.flows);
            assert_eq!(
                page.rows.iter().map(|r| r.bytes_out).sum::<u64>(),
                row.bytes_out
            );
            assert_eq!(
                page.rows.iter().map(|r| r.bytes_in).sum::<u64>(),
                row.bytes_in
            );
        }
    }
    let fuzzy = s
        .query_flows(&FlowQuery {
            host: Some("example.org".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(fuzzy.total, 2);
    assert!(fuzzy.rows.iter().any(|r| r.state == FlowState::Interrupted));
}

#[test]
fn legacy_archive_without_tracking_column_survives_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("skynet.duckdb");
    {
        let s = Store::open(dir.path()).unwrap();
        s.insert_flows(&[flow(1, DAY0, "legacy", None, 7)]).unwrap();
    }
    let archive = dir.path().join("archive/flows/day=2026-12-05");
    std::fs::create_dir_all(&archive).unwrap();
    {
        let conn = duckdb::Connection::open(&database).unwrap();
        let path = archive
            .join("legacy.parquet")
            .to_string_lossy()
            .replace('\'', "''");
        conn.execute_batch(&format!(
            "DROP VIEW flows_all; ALTER TABLE flows DROP COLUMN interrupted;
            COPY flows TO '{path}' (FORMAT PARQUET); DELETE FROM flows;
            CREATE VIEW flows_all AS SELECT * FROM flows;"
        ))
        .unwrap();
    }
    let s = Store::open(dir.path()).unwrap();
    let mut live = flow(2, DAY0 + MS_PER_DAY, "new", None, 42);
    live.state = FlowState::Interrupted;
    s.insert_flows(&[live]).unwrap();
    s.archive_flows_before(day_index(DAY0) + 2).unwrap();
    let rows = s.query_flows(&FlowQuery::default()).unwrap().rows;
    assert_eq!(
        (rows[0].state, rows[1].state),
        (FlowState::Interrupted, FlowState::Closed)
    );
}
