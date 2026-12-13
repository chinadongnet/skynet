//! 服务内回归。只在临时目录写入，证书和驱动均使用替身。
use super::*;

fn ask(h: &Harness, id: u64, app: &str) -> PromptAnswer {
    h.core.handle_event(connect_pid(
        proto::ACTION_PENDING,
        id,
        id as u32,
        app,
        tcp_out("192.168.1.5:50100", "93.184.216.34:443"),
    ));
    let p = h
        .core
        .prompts()
        .into_iter()
        .find(|p| p.pid == id as u32)
        .unwrap();
    PromptAnswer {
        prompt_id: p.prompt_id,
        revision: p.revision,
        allow: true,
        duration: RememberDuration::Forever,
        scope: RememberScope::App,
    }
}

fn retry(h: &Harness) {
    for _ in 0..5 {
        h.core.tick(now_ms());
    }
}

#[test]
fn missing_identity_never_merges_or_persists() {
    let h = Harness::new(block_mode());
    let other = ask(&h, 100, "");
    let mut id = 101;
    for scope in [
        RememberScope::App,
        RememberScope::Host,
        RememberScope::Destination,
    ] {
        for duration in [
            RememberDuration::Once,
            RememberDuration::Minutes15,
            RememberDuration::Hour1,
            RememberDuration::Session,
            RememberDuration::Forever,
        ] {
            for allow in [false, true] {
                let answer = PromptAnswer {
                    allow,
                    scope,
                    duration,
                    ..ask(&h, id, "")
                };
                assert_eq!(h.core.prompts().len(), 2);
                assert!(h.core.prompts().iter().all(|p| p.app.path.is_empty()));
                let result = h.core.resolve_prompt(answer);
                if duration == RememberDuration::Once {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err().code, "remember_failed");
                }
                let verdicts = h.backend.take_verdicts();
                assert_eq!(verdicts.len(), 1);
                assert_eq!(verdicts[0].request_id, id);
                assert_eq!(
                    verdicts[0].verdict,
                    if allow {
                        proto::VERDICT_ALLOW
                    } else {
                        proto::VERDICT_BLOCK
                    }
                );
                assert_eq!(h.core.prompts()[0].prompt_id, other.prompt_id);
                assert!(h.core.rules().iter().all(|r| r.builtin));
                id += 1;
            }
        }
    }
    let _ = ask(&h, id, BROWSER);
    assert_eq!(h.core.prompts().len(), 2);
    let manual = h
        .core
        .save_rule(Rule {
            app_path: None,
            ..allow_rule("")
        })
        .unwrap();
    assert!(!manual.from_prompt && manual.app_path.is_none());
}

#[test]
fn missing_path_never_inherits_a_reused_pids_hash() {
    let h = Harness::new(block_mode());
    h.core
        .save_rule(Rule {
            name: "哈希规则".into(),
            enabled: true,
            action: RuleAction::Allow,
            sha256: Some("ab".repeat(32)),
            ..Default::default()
        })
        .unwrap();
    let _ = ask(&h, 9, "");
    assert!(h.core.prompts()[0].app.sha256.is_none());
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn hit_during_snapshot_write_survives_publication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rules.json");
    let mut live = RuleEngine::load(&path).unwrap();
    let saved = live.save_rule(allow_rule(BROWSER_DOS), 123).unwrap();
    let mut next = live.clone();
    next.persist().unwrap();
    live.record_hit(saved.id, 456);
    next.merge_hits(&live);
    assert!(next.dirty());
    next.persist().unwrap();
    let rules = RuleEngine::load(&path).unwrap().list();
    let rule = rules.iter().find(|r| r.id == saved.id).unwrap();
    assert_eq!((rule.hits, rule.last_hit_at), (1, Some(456)));
}

#[test]
fn valid_identity_scopes_preserve_action_and_lifetime() {
    let h = Harness::new(block_mode());
    let mut id = 300;
    for scope in [
        RememberScope::App,
        RememberScope::Host,
        RememberScope::Destination,
    ] {
        for duration in [
            RememberDuration::Once,
            RememberDuration::Minutes15,
            RememberDuration::Hour1,
            RememberDuration::Session,
            RememberDuration::Forever,
        ] {
            for allow in [false, true] {
                let answer = PromptAnswer {
                    allow,
                    scope,
                    duration,
                    ..ask(&h, id, BROWSER)
                };
                let before = now_ms();
                h.core.resolve_prompt(answer).unwrap();
                id += 1;
                let rules: Vec<_> = h.core.rules().into_iter().filter(|r| !r.builtin).collect();
                if duration == RememberDuration::Once {
                    assert!(rules.is_empty());
                    continue;
                }
                assert_eq!(rules.len(), 1);
                let rule = &rules[0];
                assert!(rule.from_prompt);
                assert_eq!(rule.app_path.as_deref(), Some(BROWSER_DOS));
                assert_eq!(
                    rule.action,
                    if allow {
                        RuleAction::Allow
                    } else {
                        RuleAction::Block
                    }
                );
                assert_eq!(rule.remote_ip.is_some(), scope != RememberScope::App);
                assert_eq!(
                    rule.remote_ports.is_some(),
                    scope == RememberScope::Destination
                );
                assert_eq!(rule.session_only, duration == RememberDuration::Session);
                match duration {
                    RememberDuration::Minutes15 => {
                        assert!(rule.expires_at.unwrap() >= before + 900_000)
                    }
                    RememberDuration::Hour1 => {
                        assert!(rule.expires_at.unwrap() >= before + 3_600_000)
                    }
                    _ => assert_eq!(rule.expires_at, None),
                }
                h.core.delete_rule(rule.id).unwrap();
            }
        }
    }
}

#[test]
fn remembered_rules_keep_a_concrete_identity() {
    let h = Harness::new(block_mode());
    let answer = ask(&h, 22, BROWSER);
    h.core.resolve_prompt(answer.clone()).unwrap();
    assert_eq!(h.core.resolve_prompt(answer).unwrap_err().code, "not_found");
    let mut saved = h.core.rules().into_iter().find(|r| !r.builtin).unwrap();
    assert!(saved.from_prompt);
    assert_eq!(saved.app_path.as_deref(), Some(BROWSER_DOS));
    saved.from_prompt = false; // 旧客户端更新时会漏掉这个字段。
    for path in [
        "",
        " ",
        "relative.exe",
        r"C:\apps\*.exe",
        r"C:\..\foo",
        r"\foo",
        "C:\\x.exe ",
    ] {
        saved.app_path = Some(path.into());
        assert_eq!(
            h.core.save_rule(saved.clone()).unwrap_err().code,
            "bad_request"
        );
    }
    assert_eq!(h.core.status().rules_revision, 1);
    let long_path = "x".repeat(proto::MAX_APP_PATH_BYTES / 2);
    assert!(!complete_path(&long_path, 0));
    assert!(complete_path(&long_path, proto::hash_app_id(&long_path)));
    assert!(crate::rules::reliable_identity("System"));
}

#[test]
fn rejected_verdict_cannot_create_or_settle_a_rule() {
    let h = Harness::new(block_mode());
    let answer = ask(&h, 77, BROWSER);
    h.backend
        .failures
        .lock()
        .extend([Operation::Verdict, Operation::Verdict]);
    assert_eq!(
        h.core.resolve_prompt(answer).unwrap_err().code,
        "unavailable"
    );
    assert!(h.core.rules().iter().all(|r| r.builtin));
    h.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    assert_eq!(h.core.prompts().len(), 1);
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn a_failed_remember_does_not_resend_the_decision() {
    let h = Harness::new(block_mode());
    let answer = ask(&h, 88, BROWSER);
    let tmp = h.core.paths().rules.with_extension("tmp");
    std::fs::create_dir(&tmp).unwrap();
    assert_eq!(
        h.core.resolve_prompt(answer.clone()).unwrap_err().code,
        "remember_failed"
    );
    assert!(h.core.prompts().is_empty());
    assert!(h.core.rules().iter().all(|r| r.builtin));
    assert_eq!(h.core.resolve_prompt(answer).unwrap_err().code, "not_found");
    assert_eq!(h.backend.take_verdicts().len(), 1);
    let session = h
        .core
        .save_rule(Rule {
            session_only: true,
            ..allow_rule(BROWSER_DOS)
        })
        .unwrap();
    h.core.delete_rule(session.id).unwrap();
    assert!(!h.core.paths().rules.exists());
    std::fs::remove_dir(tmp).unwrap();
    h.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn failed_edits_leave_disk_memory_cache_and_prompts_unchanged() {
    let h = Harness::new(block_mode());
    let saved = h.core.save_rule(allow_rule(r"C:\other.exe")).unwrap();
    let _ = ask(&h, 55, BROWSER);
    let original = h.core.rules();
    let path = &h.core.paths().rules;
    let tmp = path.with_extension("tmp");
    std::fs::create_dir(&tmp).unwrap();
    h.backend.calls.lock().clear();
    let update = Rule {
        app_path: Some(BROWSER_DOS.into()),
        ..saved
    };
    assert_eq!(
        h.core.save_rule(update.clone()).unwrap_err().code,
        "internal"
    );
    assert_eq!(h.core.delete_rule(update.id).unwrap_err().code, "internal");
    assert_eq!(h.core.rules(), original);
    assert_eq!(RuleEngine::load(path).unwrap().list(), original);
    assert_eq!(h.core.prompts().len(), 1);
    assert!(h.backend.calls.lock().is_empty());
    std::fs::remove_dir(tmp).unwrap();
    h.core.save_rule(update.clone()).unwrap();
    assert_eq!(h.backend.take_verdicts().len(), 1);
    h.core.delete_rule(update.id).unwrap();
    assert_eq!(RuleEngine::load(path).unwrap().list(), h.core.rules());
}

#[test]
fn concurrent_creates_survive_reload() {
    let h = Harness::new(block_mode());
    std::thread::scope(|scope| {
        for i in 0..8 {
            let core = h.core.clone();
            scope.spawn(move || core.save_rule(allow_rule(&format!(r"C:\{i}.exe"))).unwrap());
        }
    });
    let reloaded = RuleEngine::load(&h.core.paths().rules).unwrap().list();
    assert_eq!(reloaded.iter().filter(|r| !r.builtin).count(), 8);
    assert_eq!(h.core.rules(), reloaded);
    assert_eq!(h.core.status().rules_revision, 8);
}

#[test]
fn retries_config_and_cache_without_claiming_early_success() {
    let h = Harness::new(Settings::default());
    h.backend.failures.lock().push_back(Operation::Config);
    h.core.set_settings(block_mode()).unwrap();
    assert_eq!(h.core.status().mode, Mode::Monitor);
    assert!(h.core.status().apply_error.is_some());
    retry(&h);
    assert_eq!(h.core.status().mode, Mode::Block);
    assert!(h.core.status().apply_error.is_none());
    h.backend.failures.lock().push_back(Operation::Flush);
    h.core.save_rule(allow_rule(BROWSER_DOS)).unwrap();
    let status = h.core.status();
    assert!(status.cache_pending);
    assert_eq!(status.flushed_revision, Some(0));
    assert_eq!(status.rules_revision, 1);
    retry(&h);
    let status = h.core.status();
    assert!(!status.cache_pending);
    assert_eq!(status.flushed_revision, Some(1));
}

#[test]
fn invalid_only_and_overflow_preserve_the_previous_settings() {
    let h = Harness::new(Settings::default());
    let mut s = decrypting();
    s.tls.apps.push(BROWSER_DOS.to_uppercase());
    let previous = h.core.set_settings(s.clone()).unwrap();
    assert_eq!(previous.tls.apps.len(), 1);
    for path in [r"D:\gone.exe", r"C:\*.exe", "", "   ", r"C:\foo\..\bar.exe"] {
        let mut bad = s.clone();
        bad.tls.apps.push(path.into());
        assert_eq!(h.core.set_settings(bad).unwrap_err().code, "bad_request");
    }
    s.tls.scope = TlsScope::AllExcept;
    s.tls.ports = (1..=17).collect();
    assert!(h.core.set_settings(s.clone()).is_err());
    s.tls.ports = vec![443];
    s.tls.apps = (0..1025).map(|i| format!(r"C:\{i}.exe")).collect();
    assert!(h.core.set_settings(s).is_err());
    assert_eq!(h.core.settings(), previous);
    assert_eq!(
        crate::settings::load(&h.core.paths().settings).unwrap(),
        previous
    );
}

#[test]
fn rejected_redirect_update_stops_and_recovers_without_partial_scope() {
    let h = Harness::new(Settings::default());
    h.core.install_ca().unwrap();
    h.backend.calls.lock().clear();
    h.backend
        .failures
        .lock()
        .push_back(Operation::Redirect(true));
    h.core.set_settings(decrypting()).unwrap();
    assert_eq!(
        *h.backend.calls.lock(),
        [
            Operation::Redirect(true),
            Operation::Redirect(false),
            Operation::Config,
            Operation::Flush
        ]
    );
    assert!(h.core.status().apply_error.is_some());
    assert!(!h.core.tls_status().active);
    assert_eq!(h.backend.last_config().flags & proto::CFG_BLOCK_QUIC, 0);
    retry(&h);
    assert!(h.core.tls_status().active);
    assert_eq!(
        h.core.status().redirect_receipt.unwrap().scope,
        Some(TlsScope::Only)
    );
}

#[test]
fn incomplete_exclusion_keeps_listener_until_disable_is_confirmed() {
    let h = Harness::new(Settings::default());
    let mut s = decrypting();
    s.tls.scope = TlsScope::AllExcept;
    h.core.set_settings(s.clone()).unwrap();
    assert!(h.core.install_ca().unwrap().active);
    let mut bad = s.clone();
    bad.tls.apps.push(r"D:\gone.exe".into());
    h.backend.calls.lock().clear();
    h.backend
        .failures
        .lock()
        .push_back(Operation::Redirect(false));
    h.core.set_settings(bad).unwrap();
    let status = h.core.status();
    assert!(!status.tls.active && status.tls.proxy_port.is_some());
    assert!(status.tls.redirect_uncertain);
    assert_eq!(
        status.redirect_receipt.unwrap().scope,
        Some(TlsScope::AllExcept)
    );
    let error = status.apply_error.unwrap();
    assert!(error.contains("gone.exe") && error.contains("关闭重定向失败"));
    assert_eq!(
        *h.backend.calls.lock(),
        [
            Operation::Redirect(false),
            Operation::Config,
            Operation::Flush
        ]
    );
    assert_eq!(h.backend.last_config().flags & proto::CFG_BLOCK_QUIC, 0);
    retry(&h);
    assert!(h.core.tls_status().proxy_port.is_none());
    assert!(!h.core.tls_status().redirect_uncertain);
    assert_eq!(h.core.status().redirect_receipt.unwrap().scope, None);
    let backend = FakeBackend::new("driver");
    h.core.set_backend(backend.clone());
    assert_eq!(backend.last_redirect().0.enabled, 0);
    h.core.set_settings(s).unwrap();
    assert_eq!(backend.last_redirect().1.len(), 1);
    assert!(h.core.tls_status().active);
    assert!(h.core.status().apply_error.is_none());
}
