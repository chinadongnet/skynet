//! 存储层的端到端测试：真实的 DuckDB 文件、Parquet 归档、正文文件和全文索引，
//! 都建在临时目录里。

use std::fs;
use std::path::Path;

use skynet_ipc::{
    AppInfo, Direction, FlowAction, FlowInfo, FlowQuery, FlowState, HttpQuery, Protocol,
    RetentionSettings, SignatureState, StatsGroup, StatsQuery, TimelineQuery,
};
use skynet_store::{day_index, day_name, BodyCapture, HttpRecord, Store, MS_PER_DAY, REDACTED};

/// 2026-12-05 00:00:00 UTC
const DAY0: i64 = 1_796_428_800_000;

fn flow(id: u64, started_at: i64, app: &str, host: Option<&str>, bytes: u64) -> FlowInfo {
    FlowInfo {
        id,
        started_at,
        ended_at: Some(started_at + 1500),
        pid: 1000 + id as u32,
        app: AppInfo {
            path: format!(r"C:\Program Files\{app}\{app}.exe"),
            name: format!("{app}.exe"),
            signature: SignatureState::Valid,
            publisher: Some(format!("{app} Inc.")),
            sha256: Some("ab".repeat(32)),
            services: vec![],
        },
        direction: Direction::Outbound,
        protocol: Protocol::Tcp,
        protocol_number: 6,
        local_ip: "192.168.1.10".into(),
        local_port: 50_000 + id as u16,
        remote_ip: format!("93.184.216.{}", id % 250),
        remote_port: 443,
        remote_host: host.map(str::to_owned),
        bytes_out: bytes,
        bytes_in: bytes * 10,
        packets_out: 5,
        packets_in: 9,
        state: FlowState::Closed,
        action: FlowAction::Observed,
        rule_id: None,
        decrypted: false,
    }
}

fn parquet_files(dir: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let Ok(days) = fs::read_dir(dir.join("archive").join("flows")) else {
        return found;
    };
    for day in days.flatten() {
        for file in fs::read_dir(day.path()).unwrap().flatten() {
            found.push(format!(
                "{}/{}",
                day.file_name().to_string_lossy(),
                file.file_name().to_string_lossy()
            ));
        }
    }
    found.sort();
    found
}

#[test]
fn flows_round_trip_with_every_field() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let mut original = flow(1, DAY0 + 1000, "chrome", Some("example.com"), 100);
    original.app.services = vec!["Dnscache".into(), "NlaSvc".into()];
    original.app.signature = SignatureState::Invalid;
    original.app.publisher = None;
    original.app.sha256 = None;
    original.direction = Direction::Inbound;
    original.protocol = Protocol::Udp;
    original.protocol_number = 17;
    original.local_ip = "fe80::1".into();
    original.remote_ip = "2001:db8::2".into();
    original.remote_port = 65535;
    original.action = FlowAction::Blocked;
    original.rule_id = Some(42);
    original.decrypted = true;
    original.bytes_in = u32::MAX as u64 * 4;
    original.ended_at = None;

    store.insert_flows(&[original.clone()]).unwrap();
    let page = store.query_flows(&FlowQuery::default()).unwrap();
    assert_eq!(page.total, 1);
    assert_eq!(page.rows, vec![original]);
}

#[test]
fn flow_filters_stats_and_timeline() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let mut flows = vec![
        flow(1, DAY0 + 1_000, "chrome", Some("www.example.com"), 100),
        flow(2, DAY0 + 2_000, "chrome", Some("cdn.example.com"), 200),
        flow(3, DAY0 + 61_000, "curl", Some("api.github.com"), 50),
        flow(4, DAY0 + 62_000, "curl", None, 7),
        flow(5, DAY0 + 121_000, "Chrome", Some("WWW.Example.com"), 1),
    ];
    flows[3].action = FlowAction::Blocked;
    flows[3].protocol = Protocol::Udp;
    flows[3].remote_port = 53;
    flows[3].remote_ip = "10.1.2.3".into();
    flows[4].direction = Direction::Inbound;
    store.insert_flows(&flows).unwrap();

    let ids = |query: FlowQuery| -> Vec<u64> {
        store
            .query_flows(&query)
            .unwrap()
            .rows
            .iter()
            .map(|row| row.id)
            .collect()
    };

    // 默认：全部，新的在前。
    assert_eq!(ids(FlowQuery::default()), [5, 4, 3, 2, 1]);
    // 程序名子串，不区分大小写。
    assert_eq!(ids(FlowQuery { app: Some("CHROME".into()), ..Default::default() }), [5, 2, 1]);
    // 域名子串，不区分大小写；没有域名的行不匹配。
    assert_eq!(ids(FlowQuery { host: Some("example".into()), ..Default::default() }), [5, 2, 1]);
    assert_eq!(ids(FlowQuery { host: Some("github".into()), ..Default::default() }), [3]);
    // IP 前缀。
    assert_eq!(ids(FlowQuery { remote_ip: Some("10.".into()), ..Default::default() }), [4]);
    assert_eq!(ids(FlowQuery { remote_port: Some(53), ..Default::default() }), [4]);
    assert_eq!(ids(FlowQuery { protocol: Some(Protocol::Udp), ..Default::default() }), [4]);
    assert_eq!(ids(FlowQuery { action: Some(FlowAction::Blocked), ..Default::default() }), [4]);
    assert_eq!(ids(FlowQuery { direction: Some(Direction::Inbound), ..Default::default() }), [5]);
    assert_eq!(ids(FlowQuery { pid: Some(1003), ..Default::default() }), [3]);
    // 时间范围：左闭右开。
    assert_eq!(
        ids(FlowQuery { from: Some(DAY0 + 2_000), to: Some(DAY0 + 62_000), ..Default::default() }),
        [3, 2]
    );
    // 空白的过滤条件等于没填。
    assert_eq!(ids(FlowQuery { app: Some("   ".into()), ..Default::default() }).len(), 5);
    // 过滤值里的 SQL 特殊字符只是普通文本。
    assert!(ids(FlowQuery { app: Some("' OR 1=1 --".into()), ..Default::default() }).is_empty());
    assert!(ids(FlowQuery { app: Some("%".into()), ..Default::default() }).is_empty());

    // 分页：total 不受 limit 影响。
    let page = store
        .query_flows(&FlowQuery { limit: 2, offset: 1, ..Default::default() })
        .unwrap();
    assert_eq!(page.total, 5);
    assert_eq!(page.rows.iter().map(|row| row.id).collect::<Vec<_>>(), [4, 3]);

    // 按程序统计。路径大小写不同算不同的键。
    let stats = store
        .query_stats(&StatsQuery {
            from: None,
            to: None,
            group_by: StatsGroup::App,
            app: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(stats.len(), 3);
    assert_eq!(stats[0].key, r"C:\Program Files\chrome\chrome.exe");
    assert_eq!(stats[0].flows, 2);
    assert_eq!(stats[0].bytes_out, 300);
    assert_eq!(stats[0].bytes_in, 3000);
    assert_eq!(stats[0].blocked, 0);
    assert_eq!(stats[1].key, r"C:\Program Files\curl\curl.exe");
    assert_eq!(stats[1].flows, 2);
    assert_eq!(stats[1].blocked, 1);
    assert_eq!(stats[1].bytes_out, 57);

    // 按域名统计：没有域名的用 IP 作键。
    let stats = store
        .query_stats(&StatsQuery {
            from: None,
            to: None,
            group_by: StatsGroup::Host,
            app: Some("curl".into()),
            limit: 10,
        })
        .unwrap();
    let keys: Vec<&str> = stats.iter().map(|row| row.key.as_str()).collect();
    assert_eq!(keys, ["api.github.com", "10.1.2.3"]);

    let stats = store
        .query_stats(&StatsQuery {
            from: None,
            to: None,
            group_by: StatsGroup::RemotePort,
            app: None,
            limit: 1,
        })
        .unwrap();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].key, "tcp/443");
    assert_eq!(stats[0].flows, 4);

    // 时间线：一分钟一个桶，只返回有数据的桶。
    let buckets = store
        .query_timeline(&TimelineQuery {
            from: DAY0,
            to: DAY0 + 600_000,
            bucket_secs: 60,
            app: None,
        })
        .unwrap();
    let summary: Vec<(i64, u64, u64)> = buckets
        .iter()
        .map(|bucket| (bucket.ts - DAY0, bucket.flows, bucket.bytes_out))
        .collect();
    assert_eq!(summary, [(0, 2, 300), (60_000, 2, 57), (120_000, 1, 1)]);

    // 桶太细时自动放宽，不会返回海量的桶。
    let buckets = store
        .query_timeline(&TimelineQuery {
            from: DAY0,
            to: DAY0 + 365 * MS_PER_DAY,
            bucket_secs: 1,
            app: None,
        })
        .unwrap();
    assert_eq!(buckets.len(), 1);
    assert_eq!(buckets[0].flows, 5);

    // 反过来的时间范围不报错。
    assert!(store
        .query_timeline(&TimelineQuery { from: 10, to: 5, bucket_secs: 1, app: None })
        .unwrap()
        .is_empty());
}

#[test]
fn archiving_moves_old_days_to_parquet_and_keeps_them_queryable() {
    let dir = tempfile::tempdir().unwrap();
    let mut expected_bytes = 0;
    {
        let store = Store::open(dir.path()).unwrap();
        let mut flows = Vec::new();
        // 4 天，每天 50 条。
        for day in 0..4i64 {
            for n in 0..50u64 {
                let id = store.next_flow_id();
                let bytes = id * 3;
                expected_bytes += bytes;
                flows.push(flow(
                    id,
                    DAY0 + day * MS_PER_DAY + n as i64 * 60_000,
                    if n % 2 == 0 { "chrome" } else { "curl" },
                    Some("example.com"),
                    bytes,
                ));
            }
        }
        store.insert_flows(&flows).unwrap();
        assert_eq!(store.status().unwrap().flow_rows, 200);
        assert_eq!(store.status().unwrap().archived_days, 0);

        // 归档前两天。
        let archived = store.archive_flows_before(day_index(DAY0) + 2).unwrap();
        assert_eq!(archived, 2);
        assert_eq!(
            parquet_files(dir.path()),
            ["day=2026-12-05/flows-0.parquet", "day=2026-12-06/flows-0.parquet"]
        );

        let status = store.status().unwrap();
        assert_eq!(status.flow_rows, 100, "归档的行应当已从表里删除");
        assert_eq!(status.archived_days, 2);
        assert!(status.archive_bytes > 0);

        // 查询结果和归档前完全一样。
        let page = store
            .query_flows(&FlowQuery { limit: 5000, ..Default::default() })
            .unwrap();
        assert_eq!(page.total, 200);
        assert_eq!(page.rows.len(), 200);
        let mut ids: Vec<u64> = page.rows.iter().map(|row| row.id).collect();
        ids.sort_unstable();
        assert_eq!(ids, (1..=200).collect::<Vec<u64>>(), "不多不少，没有重复");
        assert_eq!(page.rows.iter().map(|row| row.bytes_out).sum::<u64>(), expected_bytes);

        // 只落在归档里的时间范围也能查到，字段完整。
        let page = store
            .query_flows(&FlowQuery {
                from: Some(DAY0),
                to: Some(DAY0 + MS_PER_DAY),
                app: Some("curl".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page.total, 25);
        assert_eq!(page.rows[0].app.publisher.as_deref(), Some("curl Inc."));
        assert_eq!(page.rows[0].remote_host.as_deref(), Some("example.com"));

        // 再归档一次同样的范围：没有新东西。
        assert_eq!(store.archive_flows_before(day_index(DAY0) + 2).unwrap(), 0);

        // 迟到的记录落在已归档的那天：生成第二个文件，而不是覆盖。
        let late = store.next_flow_id();
        store
            .insert_flows(&[flow(late, DAY0 + 5, "late", None, 1)])
            .unwrap();
        assert_eq!(store.archive_flows_before(day_index(DAY0) + 2).unwrap(), 1);
        assert!(parquet_files(dir.path()).contains(&"day=2026-12-05/flows-1.parquet".to_owned()));
        assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 201);
    }

    // 重新打开：归档仍然可查，编号接着往后分配。
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 201);
    assert_eq!(store.next_flow_id(), 202);

    // 统计跨表和归档。
    let stats = store
        .query_stats(&StatsQuery {
            from: None,
            to: None,
            group_by: StatsGroup::App,
            app: None,
            limit: 10,
        })
        .unwrap();
    assert_eq!(stats.iter().map(|row| row.flows).sum::<u64>(), 201);

    // 删除最早一天的归档。
    assert_eq!(store.remove_archives_before(day_index(DAY0) + 1).unwrap(), 1);
    assert_eq!(parquet_files(dir.path()), ["day=2026-12-06/flows-0.parquet"]);
    assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 150);

    // 全部删掉之后视图退回只有表，查询不报错。
    assert_eq!(store.remove_archives_before(i64::MAX).unwrap(), 1);
    assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 100);
    assert_eq!(store.status().unwrap().archived_days, 0);
}

#[test]
fn interrupted_archive_is_recovered_on_open() {
    let dir = tempfile::tempdir().unwrap();
    let day_dir = dir
        .path()
        .join("archive")
        .join("flows")
        .join(format!("day={}", day_name(day_index(DAY0))));

    {
        let store = Store::open(dir.path()).unwrap();
        store
            .insert_flows(&[
                flow(1, DAY0 + 1, "a", None, 1),
                flow(2, DAY0 + 2, "b", None, 2),
            ])
            .unwrap();
        store.archive_flows_before(day_index(DAY0) + 1).unwrap();
        // 再放一条当天之后的记录留在表里。
        store
            .insert_flows(&[flow(3, DAY0 + MS_PER_DAY + 1, "c", None, 3)])
            .unwrap();
    }

    // 情况一：事务已提交但文件还没改名（行不在表里，临时文件是唯一的一份）。
    fs::rename(
        day_dir.join("flows-0.parquet"),
        day_dir.join("flows-0.parquet.tmp"),
    )
    .unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        assert!(day_dir.join("flows-0.parquet").exists(), "临时文件应当被转正");
        assert!(!day_dir.join("flows-0.parquet.tmp").exists());
        assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 3);
    }

    // 情况二：事务没提交（行还在表里），临时文件是多余的副本。
    // 用现有归档文件的一份拷贝冒充，并把同样的行放回表里。
    fs::copy(
        day_dir.join("flows-0.parquet"),
        day_dir.join("flows-1.parquet.tmp"),
    )
    .unwrap();
    fs::remove_file(day_dir.join("flows-0.parquet")).unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        // 此刻 flows-1.parquet.tmp 被当成"已提交"转正了（表里没有这些行）。
        assert!(day_dir.join("flows-1.parquet").exists());
        assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 3);
        // 把同样的两行写回表里，再造一个临时文件。
        store
            .insert_flows(&[
                flow(1, DAY0 + 1, "a", None, 1),
                flow(2, DAY0 + 2, "b", None, 2),
            ])
            .unwrap();
    }
    fs::rename(
        day_dir.join("flows-1.parquet"),
        day_dir.join("flows-1.parquet.tmp"),
    )
    .unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        assert!(!day_dir.join("flows-1.parquet.tmp").exists(), "未提交的临时文件应当被丢弃");
        assert!(!day_dir.join("flows-1.parquet").exists());
        // 行只有表里的一份，没有重复。
        assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 3);
    }

    // 情况三：临时文件本身是坏的。
    fs::write(day_dir.join("flows-9.parquet.tmp"), b"not a parquet file").unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        assert!(!day_dir.join("flows-9.parquet.tmp").exists());
        assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 3);
    }
}

fn http(ts: i64, host: &str, path: &str) -> HttpRecord {
    HttpRecord {
        ts,
        flow_id: Some(7),
        pid: 4321,
        app_path: r"C:\tools\curl.exe".into(),
        app_name: "curl.exe".into(),
        protocol: "http/1.1".into(),
        method: "GET".into(),
        host: host.into(),
        path: path.into(),
        status: 200,
        request_headers: vec![("User-Agent".into(), "curl/8.0".into())],
        response_headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
        request_body: None,
        response_body: None,
        request_bytes: 80,
        response_bytes: 120,
        duration_ms: 35,
        remote_ip: "93.184.216.34".into(),
        remote_port: 443,
    }
}

fn body(data: &[u8]) -> Option<BodyCapture> {
    Some(BodyCapture {
        data: data.to_vec(),
        size: data.len() as u64,
        truncated: false,
    })
}

/// 在目录下所有文件的原始字节里找一段内容。
fn disk_contains(dir: &Path, needle: &[u8]) -> bool {
    fn walk(dir: &Path, needle: &[u8]) -> bool {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if walk(&path, needle) {
                    return true;
                }
            } else if let Ok(bytes) = fs::read(&path) {
                if bytes.windows(needle.len()).any(|window| window == needle) {
                    return true;
                }
            }
        }
        false
    }
    walk(dir, needle)
}

#[test]
fn http_records_bodies_search_and_redaction() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Store::open(dir.path()).unwrap();

        let mut login = http(DAY0 + 1000, "api.example.com", "/v1/login?next=%2Fhome");
        login.method = "POST".into();
        login.status = 401;
        login.request_headers = vec![
            ("Authorization".into(), "Bearer TOPSECRETTOKEN".into()),
            ("Cookie".into(), "sid=COOKIESECRET".into()),
            ("X-Request-Marker".into(), "PLAINMARKER".into()),
            ("Content-Type".into(), "application/json".into()),
        ];
        login.response_headers = vec![
            ("Set-Cookie".into(), "sid=SETCOOKIESECRET; HttpOnly".into()),
            ("Content-Type".into(), "application/json; charset=utf-8".into()),
        ];
        login.request_body = body(br#"{"user":"alice","note":"zebra crossing"}"#);
        login.response_body = body(r#"{"error":"用户名或密码错误"}"#.as_bytes());

        let mut image = http(DAY0 + 2000, "cdn.example.com", "/logo.png");
        image.response_headers = vec![("Content-Type".into(), "image/png".into())];
        image.response_body = Some(BodyCapture {
            data: vec![0x89, b'P', b'N', b'G', 0, 1, 2, 3, 0xff, 0xfe],
            size: 50_000,
            truncated: true,
        });

        let mut raw = http(DAY0 + 3000, "mqtt.example.org", "");
        raw.protocol = "raw".into();
        raw.method = String::new();
        raw.status = 0;
        raw.request_headers.clear();
        raw.response_headers.clear();
        raw.request_body = body(b"CONNECT walrus-device-17");

        let summaries = store.insert_http(vec![login, image, raw], true).unwrap();
        assert_eq!(summaries.iter().map(|s| s.id).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(summaries[0].content_type.as_deref(), Some("application/json"));
        assert_eq!(summaries[1].content_type.as_deref(), Some("image/png"));
        assert_eq!(summaries[2].content_type, None);

        // 全文检索要提交之后才可见。
        store.flush().unwrap();

        let ids = |query: HttpQuery| -> Vec<u64> {
            store
                .query_http(&query)
                .unwrap()
                .rows
                .iter()
                .map(|row| row.id)
                .collect()
        };
        let text = |t: &str| HttpQuery { text: Some(t.into()), ..Default::default() };

        assert_eq!(ids(HttpQuery::default()), [3, 2, 1]);
        assert_eq!(ids(HttpQuery { host: Some("EXAMPLE.COM".into()), ..Default::default() }), [2, 1]);
        assert_eq!(ids(HttpQuery { method: Some("post".into()), ..Default::default() }), [1]);
        assert_eq!(ids(HttpQuery { status: Some(401), ..Default::default() }), [1]);
        assert_eq!(ids(HttpQuery { app: Some("curl".into()), ..Default::default() }).len(), 3);
        assert_eq!(
            ids(HttpQuery { from: Some(DAY0 + 2000), to: Some(DAY0 + 3000), ..Default::default() }),
            [2]
        );

        // 正文里的词。
        assert_eq!(ids(text("zebra")), [1]);
        assert_eq!(ids(text(r#""zebra crossing""#)), [1]);
        assert_eq!(ids(text("密码错误")), [1]);
        assert_eq!(ids(text("walrus")), [3]);
        // URL 和头。
        assert_eq!(ids(text("login")), [1]);
        assert_eq!(ids(text("logo.png")), [2]);
        assert_eq!(ids(text("PLAINMARKER")), [1]);
        // 全文和其他条件组合。
        assert_eq!(ids(HttpQuery { status: Some(200), ..text("example") }), [2]);
        assert!(ids(text("nonexistentword")).is_empty());
        // 脱敏掉的值搜不到。
        assert!(ids(text("TOPSECRETTOKEN")).is_empty());
        assert!(ids(text("COOKIESECRET")).is_empty());

        // 详情：头已脱敏，正文完整。
        let detail = store.get_http(1).unwrap().unwrap();
        assert_eq!(detail.summary.path, "/v1/login?next=%2Fhome");
        let request_headers: std::collections::HashMap<_, _> =
            detail.request_headers.iter().cloned().collect();
        assert_eq!(request_headers["Authorization"], format!("Bearer {REDACTED}"));
        assert_eq!(request_headers["Cookie"], format!("sid={REDACTED}"));
        assert_eq!(request_headers["X-Request-Marker"], "PLAINMARKER");
        assert_eq!(
            detail.response_headers[0],
            ("Set-Cookie".to_owned(), format!("sid={REDACTED}; HttpOnly"))
        );
        let request_body = detail.request_body.unwrap();
        assert_eq!(
            request_body.text.as_deref(),
            Some(r#"{"user":"alice","note":"zebra crossing"}"#)
        );
        assert_eq!(request_body.base64, None);
        assert!(!request_body.truncated);
        assert_eq!(
            detail.response_body.unwrap().text.as_deref(),
            Some(r#"{"error":"用户名或密码错误"}"#)
        );

        // 二进制正文以 Base64 返回，保留"线路大小"和"截断"标记。
        let detail = store.get_http(2).unwrap().unwrap();
        assert!(detail.request_body.is_none());
        let image_body = detail.response_body.unwrap();
        assert_eq!(image_body.text, None);
        assert_eq!(image_body.base64.as_deref(), Some("iVBORwABAgP//g=="));
        assert_eq!(image_body.size, 50_000);
        assert_eq!(image_body.stored, 10);
        assert!(image_body.truncated);

        assert!(store.get_http(999).unwrap().is_none());
        assert_eq!(store.status().unwrap().http_rows, 3);
    }

    // 关闭之后直接扫磁盘上的原始字节。
    // 对照组：没脱敏的头值确实能在磁盘上找到，说明这种扫描看得见头的内容。
    assert!(
        disk_contains(dir.path(), b"PLAINMARKER"),
        "对照失败：扫描看不到未脱敏的头，下面的断言就没有意义"
    );
    for secret in ["TOPSECRETTOKEN", "COOKIESECRET", "SETCOOKIESECRET"] {
        assert!(
            !disk_contains(dir.path(), secret.as_bytes()),
            "脱敏后的值 {secret} 不应当出现在磁盘上"
        );
    }

    // 重新打开：记录、正文、索引都还在，编号继续。
    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.query_http(&HttpQuery::default()).unwrap().total, 3);
    assert_eq!(
        store
            .query_http(&HttpQuery { text: Some("zebra".into()), ..Default::default() })
            .unwrap()
            .total,
        1
    );
    let next = store
        .insert_http(vec![http(DAY0 + 9000, "x.test", "/")], true)
        .unwrap();
    assert_eq!(next[0].id, 4);
}

#[test]
fn reopen_purges_orphan_index_docs_and_skips_their_ids() {
    let dir = tempfile::tempdir().unwrap();
    {
        let store = Store::open(dir.path()).unwrap();
        let mut record = http(DAY0, "orphan.example.com", "/gone");
        record.response_body = body(b"unique-orphan-token-xyz");
        store.insert_http(vec![record], true).unwrap();
    }
    // 模拟：数据库里的删除已经持久，索引提交还没跟上。
    {
        let conn = duckdb::Connection::open(dir.path().join("skynet.duckdb")).unwrap();
        conn.execute("DELETE FROM http", []).unwrap();
    }

    let store = Store::open(dir.path()).unwrap();
    assert_eq!(store.query_http(&HttpQuery::default()).unwrap().total, 0);
    assert_eq!(
        store
            .query_http(&HttpQuery {
                text: Some("unique-orphan-token-xyz".into()),
                ..Default::default()
            })
            .unwrap()
            .total,
        0,
        "孤儿索引文档应当在打开时清掉"
    );
    let next = store
        .insert_http(vec![http(DAY0 + 1000, "fresh.example.com", "/")], true)
        .unwrap();
    assert!(next[0].id > 1, "编号应跳过已占用过的水位，避免撞上旧索引");
}

#[test]
fn redaction_can_be_turned_off() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let mut record = http(DAY0, "example.com", "/");
    record.request_headers = vec![("Authorization".into(), "Bearer VISIBLE".into())];
    store.insert_http(vec![record], false).unwrap();
    let detail = store.get_http(1).unwrap().unwrap();
    assert_eq!(detail.request_headers[0].1, "Bearer VISIBLE");
}

#[test]
fn retention_expires_plaintext_and_enforces_the_size_cap() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let now = DAY0 + 10 * MS_PER_DAY + 3_600_000;

    // 每条记录一个不可压缩的、各不相同的 64 KB 正文。
    let noise = |seed: u64| -> Vec<u8> {
        let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..64 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect()
    };

    let mut records = Vec::new();
    // 10 条旧的（9 天前），40 条新的（最近 40 分钟）。
    for n in 0..10u64 {
        let mut record = http(now - 9 * MS_PER_DAY + n as i64, "old.example.com", "/old");
        record.response_body = body(&noise(n));
        records.push(record);
    }
    for n in 0..40u64 {
        let mut record = http(now - 2_400_000 + n as i64 * 60_000, "new.example.com", "/new");
        record.response_body = body(&noise(1000 + n));
        records.push(record);
    }
    // 两条记录共用同一个正文：删掉其中一条时正文不能被清掉。
    let shared = noise(77);
    let mut old_shared = http(now - 9 * MS_PER_DAY, "old.example.com", "/shared");
    old_shared.response_body = body(&shared);
    let mut new_shared = http(now - 1000, "new.example.com", "/shared");
    new_shared.response_body = body(&shared);
    records.push(old_shared);
    records.push(new_shared);

    store.insert_http(records, true).unwrap();
    store.flush().unwrap();
    let before = store.status().unwrap();
    assert_eq!(before.http_rows, 52);
    assert!(before.blob_bytes > 51 * 60 * 1024, "{}", before.blob_bytes);

    // 同时放一些连接记录，验证归档策略。
    let flows: Vec<FlowInfo> = (0..10)
        .map(|day| flow(day as u64 + 1, DAY0 + day * MS_PER_DAY + 5, "app", None, 1))
        .chain(std::iter::once(flow(100, now - 1000, "app", None, 1)))
        .collect();
    store.insert_flows(&flows).unwrap();

    // 第一轮：只按时间清理（容量上限给得很大）。
    let settings = RetentionSettings {
        flow_hot_days: 3,
        flow_archive_days: 6,
        plaintext_days: 7,
        plaintext_max_mb: 1024,
    };
    let report = store.run_retention(&settings, now).unwrap();
    assert_eq!(report.http_removed, 11, "10 条旧记录加 1 条旧的共享正文记录");
    assert_eq!(report.blobs_removed, 10, "共享的正文还被新记录引用，不能删");

    let status = store.status().unwrap();
    assert_eq!(status.http_rows, 41);
    // 共享正文仍然读得出来。
    let shared_row = store
        .query_http(&HttpQuery { text: Some("shared".into()), ..Default::default() })
        .unwrap();
    assert_eq!(shared_row.total, 1);
    let detail = store.get_http(shared_row.rows[0].id).unwrap().unwrap();
    assert_eq!(detail.response_body.unwrap().stored, 64 * 1024);
    // 被删的记录搜不到了。
    assert_eq!(
        store
            .query_http(&HttpQuery { text: Some("old".into()), ..Default::default() })
            .unwrap()
            .total,
        0
    );

    // 连接记录：今天是第 10 天。保留最近 3 天在库里（第 8、9、10 天），
    // 第 0..=7 天归档；归档保留 6 天，所以第 0..=3 天被删除，剩第 4..=7 天。
    assert_eq!(report.days_archived, 8);
    assert_eq!(report.archive_days_removed, 4);
    assert_eq!(status.flow_rows, 3);
    assert_eq!(status.archived_days, 4);
    assert_eq!(store.query_flows(&FlowQuery::default()).unwrap().total, 7);

    // 第二轮：容量上限 1 MB，41 条 × 64 KB 远超上限，要从最旧的开始删到上限以内。
    let tight = RetentionSettings {
        plaintext_max_mb: 1,
        ..settings
    };
    let report = store.run_retention(&tight, now).unwrap();
    assert!(report.http_removed > 0);
    let status = store.status().unwrap();
    assert!(status.blob_bytes <= 1024 * 1024, "{}", status.blob_bytes);
    assert!(status.http_rows > 0, "不应当把所有记录都删光");
    assert!(status.http_rows <= 16);
    // 留下的是最新的那些。
    let remaining = store.query_http(&HttpQuery::default()).unwrap();
    let oldest_kept = remaining.rows.iter().map(|row| row.ts).min().unwrap();
    assert!(oldest_kept > now - 1_200_000, "应当从最旧的开始删");
    // 每条留下的记录的正文都还在。
    for row in &remaining.rows {
        let detail = store.get_http(row.id).unwrap().unwrap();
        assert_eq!(detail.response_body.unwrap().stored, 64 * 1024);
    }
}

/// 规模测试：默认 200 万条、跨 30 天，其中 23 天归档成 Parquet。平时不跑：
///
/// ```text
/// cargo test --release -p skynet-store --test store -- --ignored --nocapture scale
/// SKYNET_SCALE_ROWS=10000000 cargo test --release ...     # 换一个行数
/// ```
///
/// 断言给的是很宽的上限（每个查询 5 秒），目的是发现数量级上的退化；实际耗时看打印出来的数字。
#[test]
#[ignore = "规模测试，耗时较长，手动运行"]
fn scale_queries_stay_fast() {
    use std::time::Instant;

    let total: u64 = std::env::var("SKYNET_SCALE_ROWS")
        .ok()
        .and_then(|text| text.parse().ok())
        .unwrap_or(2_000_000);
    const DAYS: u64 = 30;
    let apps = ["chrome", "msedge", "curl", "svchost", "code", "teams", "steam", "python"];

    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();

    let started = Instant::now();
    let mut id = 0u64;
    while id < total {
        let batch: Vec<FlowInfo> = (id..(id + 50_000).min(total))
            .map(|id| {
                // 均匀铺在 30 天里。
                let at = DAY0 + (id * DAYS * MS_PER_DAY as u64 / total) as i64;
                let app = apps[(id % apps.len() as u64) as usize];
                let host = format!("host{}.site{}.example", id % 5000, id % 37);
                let mut row = flow(id + 1, at, app, Some(&host), 100 + id % 4000);
                row.remote_port = if id % 10 == 0 { 80 } else { 443 };
                if id % 50 == 0 {
                    row.action = FlowAction::Blocked;
                }
                row
            })
            .collect();
        id += batch.len() as u64;
        store.insert_flows(&batch).unwrap();
    }
    println!("写入 {total} 条：{:.1?}", started.elapsed());

    let now = DAY0 + DAYS as i64 * MS_PER_DAY - 1;
    let started = Instant::now();
    let report = store.run_retention(&RetentionSettings::default(), now).unwrap();
    println!("归档 {} 天：{:.1?}", report.days_archived, started.elapsed());
    assert_eq!(report.days_archived as u64, DAYS - 7);

    let status = store.status().unwrap();
    println!(
        "库内 {} 条，{} MB；归档 {} 天，{} MB",
        status.flow_rows,
        status.database_bytes / (1024 * 1024),
        status.archived_days,
        status.archive_bytes / (1024 * 1024)
    );

    let timed = |name: &str, run: &dyn Fn() -> u64| {
        let started = Instant::now();
        let rows = run();
        let elapsed = started.elapsed();
        println!("{name}: {rows} 行，{elapsed:.1?}");
        assert!(elapsed.as_secs_f64() < 5.0, "{name} 用了 {elapsed:.1?}");
        rows
    };

    let all = timed("不带条件的第一页", &|| {
        store.query_flows(&FlowQuery::default()).unwrap().total
    });
    assert_eq!(all, total, "归档之后一条都不能少");

    let by_app = timed("按程序筛选", &|| {
        store
            .query_flows(&FlowQuery { app: Some("curl".into()), ..FlowQuery::default() })
            .unwrap()
            .total
    });
    assert_eq!(by_app, total / apps.len() as u64);

    timed("按域名子串筛选", &|| {
        store
            .query_flows(&FlowQuery { host: Some("host4242.".into()), ..FlowQuery::default() })
            .unwrap()
            .total
    });
    timed("程序 + 端口 + 动作 + 最早的一天（在归档里）", &|| {
        store
            .query_flows(&FlowQuery {
                from: Some(DAY0),
                to: Some(DAY0 + MS_PER_DAY),
                app: Some("chrome".into()),
                remote_port: Some(80),
                action: Some(FlowAction::Blocked),
                ..FlowQuery::default()
            })
            .unwrap()
            .total
    });
    timed("翻到很后面的一页", &|| {
        store
            .query_flows(&FlowQuery { offset: (total / 2) as u32, limit: 200, ..FlowQuery::default() })
            .unwrap()
            .rows
            .len() as u64
    });
    timed("按程序统计", &|| {
        store
            .query_stats(&StatsQuery { from: None, to: None, group_by: StatsGroup::App, app: None, limit: 50 })
            .unwrap()
            .len() as u64
    });
    timed("按域名统计（18.5 万个不同的域名）", &|| {
        store
            .query_stats(&StatsQuery { from: None, to: None, group_by: StatsGroup::Host, app: None, limit: 50 })
            .unwrap()
            .len() as u64
    });
    timed("30 天的时间线，每小时一个桶", &|| {
        store
            .query_timeline(&TimelineQuery { from: DAY0, to: now, bucket_secs: 3600, app: None })
            .unwrap()
            .len() as u64
    });
}

#[path = "review/cases.rs"]
mod review;
