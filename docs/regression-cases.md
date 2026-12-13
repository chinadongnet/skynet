# Skynet 缺陷复现附录

[开发方案与修复标准](development-plan.md) · [调试与验收手册](hyperv-validation.md)

这九个用例来自 `23c5e8f` 的独立审查副本。测试以建议的正确行为为断言，原版触发断言失败即复现差异。下列代码固定在审查时的版本。阶段 A 起，仓库已收录对应测试，当前分支直接用 `cargo test --workspace --locked --no-fail-fast review_ -- --include-ignored` 对照全部九项，结果见 [A、B 实施记录](phase-ab-results.md) 和 [C、D 实施记录](phase-cd-results.md)，勿重复追加。本附录保留原始代码，便于重现，修复后请按下表更新测试夹具和边界断言。

## 1. 复现方法

先按调试手册准备一份未修改的基线源码并跑原始测试。仅在独立测试副本使用以下两组代码，均依赖原项目测试模块中的辅助类型和函数，不可单独通过 rustc 运行。

1. 将第 3 节 Rust 块原样保存为副本根目录 `review_cases.rs`。在 `crates/skynet-service/src/core_tests.rs` 文件末尾另起一行加入 `include!("../../../review_cases.rs");`。
2. 将第 4 节 Rust 块原样保存为副本根目录 `review_store.rs`。在 `crates/skynet-store/tests/store.rs` 文件末尾另起一行加入 `include!("../../../review_store.rs");`。
3. 在副本根目录分别运行两个命令。第一组有失败会提前结束整个工作区的测试，所以存储组单独执行。使用已缓存的依赖时可以追加 Cargo 的 `--offline` 选项。

```powershell
cargo test --workspace --locked review_ -- --nocapture
cargo test --workspace --locked --test store review_ -- --nocapture
```

基线的服务组应执行 7 个用例，存储组应执行 2 个用例。若编译失败、服务夹具初始化失败、无法绑定回环端口或目录不可写，都不能算作复现。每例核对失败行与以下观察是否一致。正式合入时将用例迁到相应测试模块，删除临时 include，避免依赖个人目录。

## 2. 基线观察与证据强度

下表用例名省略共同前缀 `review_`。

| 编号 | 用例 | 原版观察 | 修复后需要补强的验证 |
|---|---|---|---|
| P01 | `remember_requires_app_identity` | 人为将应用路径设为空，通过构造和保存函数得到 `app_path: None`，仅剩出站方向 | 替身解析器直接返回未知身份，从真实回答入口验证三种范围、两种动作；禁止误伤手工全局规则 |
| P02 | `unresolvable_tls_exclusion` | 假卷映射失败，TLS 仍活动，驱动配置为全部程序且排除项为空 | 校验关闭顺序、已有会话、失败恢复与真实来宾测试，现用例没有采集真实流量 |
| P03 | `rule_save_reports_failure` | 临时规则路径是目录，保存却返回成功 | 增删改、重试和重启一致性。若 API 改成结构化回执，核对实际持久化字段 |
| P04 | `late_verdict_status` | 模拟回答后才到达的超时拒绝事件，最后推送仍为允许 | 当前替身记录请求但没有模拟驱动拒收。改造后模拟“请求已结束”并延迟送达权威事件；另测已接受后收到重复旧事件，不能无条件以后到者为准 |
| P05 | `explicit_ask_loopback` | Ask 规则命中为 1，弹窗数为 0，替身收到放行 | 检查默认放行、显式允许与拒绝、两种地址族、未上报场景 |
| P06 | `partial_group_shows_pending_endpoint` | 第一条结算后快照仍为 111 / 50000 / 尾号 34，剩余应为 222 / 50001 / 尾号 35 | 核对同 ID 更新、修订号、父进程与截止时间，验证界面也被更新 |
| P07 | `lost_backend_active_flow` | 替换后端、模拟时钟推进一小时后旧流仍活跃 | 加入会话区分、流编号复用、实际连接仍在及只断开 UI 这四类对照 |
| P08 | `drill_down_without_hostname` | 一条无域名数据的分组键为 IP，旧页面将其传给 host 查询，返回 0 条 | 新版改用精确分组参数，此处同步更新查询构造。保留用户手工输入的模糊搜索语义 |
| P09 | `fulltext_with_time_range` | 50,001 条同词记录中最早窗口先命中 1 条，加相同关键词后为 0 | 增加小于和等于上限、只检索关键词、深分页和完整性标志等对照 |

这些是不同层次的观察，不能合并表述为九个已经在真实内核中复现的故障。P01 是直接注入构造数据，P04 是状态机顺序模拟，P08 是用服务端查询复现前端现有参数组合。P09 使用真实的临时 DuckDB 和 Tantivy 数据。

## 3. 服务状态机及规则构造

文件名 `review_cases.rs`，依赖 `core_tests.rs` 内的 `Harness`、`FakeBackend`、`FakeApps` 和假证书信任库。P02 会启动测试代理，使用回环监听，不安装真实系统根证书。

```rust
#[test]
fn review_rule_save_reports_failure() {
    let h = Harness::new(block_mode());
    std::fs::create_dir_all(&h.core.paths().rules).unwrap();
    let result = h.core.save_rule(allow_rule(BROWSER_DOS));
    assert!(
        result.is_err(),
        "rules.json is a directory but save_rule returned Ok"
    );
}

#[test]
fn review_partial_group_shows_pending_endpoint() {
    let h = Harness::new(block_mode());
    for (id, pid, ip, port) in [(54, 111, 34, 50000), (55, 222, 35, 50001)] {
        h.core
            .handle_event(dns_event("api.example.com", [93, 184, 216, ip]));
        let ep = tcp_out(
            &format!("192.168.1.5:{port}"),
            &format!("93.184.216.{ip}:443"),
        );
        h.core
            .handle_event(connect_pid(proto::ACTION_PENDING, id, pid, BROWSER, ep));
    }
    assert_eq!(h.core.prompts().len(), 1);
    h.core
        .save_rule(Rule {
            remote_ip: Some("93.184.216.34".into()),
            ..allow_rule(BROWSER_DOS)
        })
        .unwrap();
    let v = h.backend.take_verdicts();
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].request_id, 54);
    let p = h.core.prompts().remove(0);
    assert_eq!(
        (p.pid, p.local_port, p.remote_ip.as_str()),
        (222, 50001, "93.184.216.35")
    );
}

#[test]
fn review_explicit_ask_loopback() {
    let h = Harness::new(Settings {
        report_loopback: true,
        ..block_mode()
    });
    let saved = h
        .core
        .save_rule(Rule {
            action: RuleAction::Ask,
            remote_ip: Some("127.0.0.1".into()),
            ..allow_rule(BROWSER_DOS)
        })
        .unwrap();
    let Event::Connect(mut e) = connect(
        proto::ACTION_PENDING,
        89,
        BROWSER,
        tcp_out("127.0.0.1:50000", "127.0.0.1:50001"),
    ) else {
        unreachable!()
    };
    e.flags = proto::EVF_LOOPBACK;
    h.core.handle_event(Event::Connect(e));
    assert_eq!(
        h.core
            .rules()
            .iter()
            .find(|r| r.id == saved.id)
            .unwrap()
            .hits,
        1
    );
    let v = h.backend.take_verdicts();
    assert_eq!(h.core.prompts().len(), 1, "explicit Ask, verdicts={v:?}");
}

#[test]
fn review_late_verdict_status() {
    let mut h = Harness::new(block_mode());
    h.core.handle_event(connect(
        proto::ACTION_PENDING,
        91,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    let p = h.core.prompts().remove(0);
    h.drain();
    h.core
        .resolve_prompt(PromptAnswer {
            prompt_id: p.prompt_id,
            allow: true,
            duration: RememberDuration::Once,
            scope: RememberScope::App,
        })
        .unwrap();
    h.core.handle_event(Event::PendResolved {
        timestamp: 0,
        request_id: 91,
        verdict: proto::VERDICT_BLOCK,
        reason: proto::RESOLVE_TIMEOUT,
    });
    assert_eq!(resolved_of(&h.drain()).last().unwrap().allowed, false);
}

#[test]
fn review_lost_backend_active_flow() {
    let h = Harness::new(block_mode());
    h.core.handle_event(established(
        77,
        BROWSER,
        tcp_out("192.168.1.5:50000", "93.184.216.34:443"),
    ));
    h.core.set_backend(Arc::new(NoBackend));
    h.core.set_backend(FakeBackend::new("driver"));
    h.core.tick(now_ms() + 3_600_000);
    assert!(
        h.core.active_flows().is_empty(),
        "still active after backend replacement with no close event"
    );
}

#[test]
fn review_unresolvable_tls_exclusion() {
    let h = Harness::new(Settings::default());
    let mut s = decrypting();
    s.tls.scope = TlsScope::AllExcept;
    s.tls.apps = vec![r"D:\unknown-volume\x.exe".to_owned()];
    h.core.set_settings(s).unwrap();
    let status = h.core.install_ca().unwrap();
    let (config, hashes) = h.backend.last_redirect();
    assert!(
        !(status.active
            && config.enabled == 1
            && config.scope == proto::REDIRECT_ALL_EXCEPT
            && hashes.is_empty()),
        "TLS active with empty exclusion list"
    );
}

#[test]
fn review_remember_requires_app_identity() {
    let h = Harness::new(block_mode());
    h.core.handle_event(connect(
        proto::ACTION_PENDING,
        101,
        BROWSER,
        tcp_out("192.168.1.5:51000", "93.184.216.34:443"),
    ));
    let mut p = h.core.prompts().remove(0);
    p.app = AppInfo {
        path: String::new(),
        name: "unknown".into(),
        ..Default::default()
    };
    let a = PromptAnswer {
        prompt_id: p.prompt_id,
        allow: true,
        duration: RememberDuration::Forever,
        scope: RememberScope::App,
    };
    let rule = rule_from_answer(&p, &a, now_ms());
    let result = h.core.save_rule(rule);
    if let Ok(saved) = result {
        assert!(
            saved.app_path.is_some(),
            "remembered app rule lost the app constraint: {:?}",
            saved
        );
    }
}
```

## 4. 存储与查询

文件名 `review_store.rs`。测试使用临时目录，数据由现有 `flow` 和 `http` 函数合成。P09 有意写入超过 5 万条的记录；若只改小样本数量，便无法覆盖候选截断边界。

```rust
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
            host: Some(stat.key.clone()),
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
```
