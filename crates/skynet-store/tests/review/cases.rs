// 23c5e8f 审查回归，按 review_ 过滤。待修项单独用 --ignored 执行。
use super::*;

#[test]
#[ignore = "TODO P08 — 见 TODO.md"]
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
            host: Some(stat.key.clone()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(page.total, stat.flows, "host group key {}", stat.key);
}

#[test]
#[ignore = "TODO P09 — 见 TODO.md"]
fn review_fulltext_with_time_range() {
    let dir = tempfile::tempdir().unwrap();
    let s = Store::open(dir.path()).unwrap();
    let rows = (0..50001)
        .map(|i| http(DAY0 + i, "example.org", "/reviewmarker"))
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
}
