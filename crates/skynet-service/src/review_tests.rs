// 23c5e8f 审查回归，按 review_ 过滤。已纳入默认测试。
use super::*;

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
    // 驱动已从等待队列取走请求，但超时事件尚未送达。
    h.backend.failures.lock().push_back(Operation::Verdict);
    let error = h.core
        .resolve_prompt(PromptAnswer {
            prompt_id: p.prompt_id,
            revision: p.revision,
            allow: true,
            duration: RememberDuration::Once,
            scope: RememberScope::App,
        })
        .unwrap_err();
    assert_eq!(error.code, "unavailable");
    assert!(resolved_of(&h.drain()).is_empty());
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
        revision: p.revision,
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
