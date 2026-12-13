use super::*;

fn pending(h: &Harness, id: u64) -> PromptInfo {
    h.core.handle_event(connect_pid(
        proto::ACTION_PENDING,
        id,
        id as u32,
        BROWSER,
        tcp_out(&format!("10.0.0.1:{}", 50000 + id), "192.0.2.1:443"),
    ));
    h.core.prompts().remove(0)
}

fn answer(info: &PromptInfo) -> PromptAnswer {
    PromptAnswer {
        prompt_id: info.prompt_id,
        revision: info.revision,
        allow: true,
        duration: RememberDuration::Once,
        scope: RememberScope::App,
    }
}

fn timeout(h: &Harness, id: u64) {
    h.core.handle_event(Event::PendResolved {
        timestamp: 0,
        request_id: id,
        verdict: proto::VERDICT_BLOCK,
        reason: proto::RESOLVE_TIMEOUT,
    });
}

#[test]
fn accepted_answer_ignores_stale_timeout_and_duplicate_request() {
    let mut h = Harness::new(block_mode());
    let p = pending(&h, 100);
    let a = answer(&p);
    h.core.resolve_prompt(a.clone()).unwrap();
    timeout(&h, 100);
    timeout(&h, 100);
    assert_eq!(h.core.resolve_prompt(a).unwrap_err().code, "not_found");
    h.core.handle_event(connect(
        proto::ACTION_PENDING,
        100,
        BROWSER,
        tcp_out("10.0.0.1:50100", "192.0.2.1:443"),
    ));
    assert!(h.core.prompts().is_empty());
    let events = resolved_of(&h.drain());
    assert_eq!(events.len(), 1);
    assert!(events[0].allowed);
    assert_eq!(events[0].reason, PromptOutcome::Answered);
    assert_eq!(h.backend.take_verdicts().len(), 1);
}

#[test]
fn failed_answer_without_terminal_event_is_unknown() {
    let mut h = Harness::new(block_mode());
    let p = pending(&h, 2);
    h.backend.failures.lock().push_back(Operation::Verdict);
    let mut a = answer(&p);
    a.duration = RememberDuration::Forever;
    assert_eq!(h.core.resolve_prompt(a).unwrap_err().code, "unavailable");
    let updated = h.core.prompts().remove(0);
    assert!(updated.awaiting_driver);
    assert!(h.core.resolve_prompt(answer(&updated)).is_err());
    h.core.tick(p.expires_at + 6000);
    assert_eq!(resolved_of(&h.drain())[0].reason, PromptOutcome::Unknown);
    assert!(h.core.rules().iter().all(|r| r.builtin));
    assert!(h.stored_flows().is_empty());
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn delayed_connect_uses_driver_timestamp() {
    let h = Harness::new(block_mode());
    let before = now_ms() - 31_000;
    let Event::Connect(mut e) = connect(
        proto::ACTION_PENDING,
        83,
        BROWSER,
        tcp_out("10.0.0.1:50100", "192.0.2.1:443"),
    ) else {
        unreachable!()
    };
    e.timestamp = ((before + 11_644_473_600_000) * 10_000) as u64;
    h.core.handle_event(Event::Connect(e));
    let p = h.core.prompts().remove(0);
    assert_eq!(p.created_at, before);
    assert_eq!(p.expires_at, before + 30_000);
    assert!(h.core.resolve_prompt(answer(&p)).is_err());
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn mixed_group_results_are_not_reported_as_a_single_allow() {
    let mut h = Harness::new(block_mode());
    let old = pending(&h, 60);
    let latest = pending(&h, 61);
    assert_eq!(
        h.core.resolve_prompt(answer(&old)).unwrap_err().code,
        "stale_prompt"
    );
    assert!(h.backend.take_verdicts().is_empty());
    assert_eq!(latest.members.len(), 2);
    h.backend.failures.lock().push_back(Operation::Verdict);
    assert!(h.core.resolve_prompt(answer(&latest)).is_err());
    let waiting = h.core.prompts().remove(0);
    assert_eq!((waiting.pid, waiting.request_count), (60, 1));
    assert!(waiting.awaiting_driver);
    assert_eq!(h.backend.take_verdicts()[0].request_id, 61);
    timeout(&h, 60);
    assert_eq!(resolved_of(&h.drain())[0].reason, PromptOutcome::Mixed);
    assert!(h.core.prompts().is_empty());
}

#[test]
fn ipv6_loopback_default_and_explicit_ask() {
    let h = Harness::new(Settings {
        report_loopback: true,
        ..block_mode()
    });
    let send = |id| {
        let Event::Connect(mut e) = connect(
            proto::ACTION_PENDING,
            id,
            BROWSER,
            tcp_out("[::1]:50000", "[::1]:443"),
        ) else {
            unreachable!()
        };
        e.flags = proto::EVF_LOOPBACK;
        h.core.handle_event(Event::Connect(e));
    };
    send(9);
    assert_eq!(h.backend.take_verdicts()[0].verdict, proto::VERDICT_ALLOW);
    h.core
        .save_rule(Rule {
            action: RuleAction::Ask,
            remote_ip: Some("::1".into()),
            ..allow_rule(BROWSER_DOS)
        })
        .unwrap();
    send(10);
    assert_eq!(h.core.prompts().len(), 1);
    assert!(h.backend.take_verdicts().is_empty());
}

#[test]
fn old_epoch_cannot_close_a_reused_flow_and_window_reconnect_does_not_end_it() {
    let mut h = Harness::new(Settings::default());
    let old = h.core.set_backend(h.backend.clone());
    let ep = tcp_out("10.0.0.1:50100", "192.0.2.1:443");
    h.core
        .handle_backend_event(old, established(7, BROWSER, ep));
    drop(h.core.subscribe());
    assert_eq!(h.core.active_flows().len(), 1);
    let current = h.core.set_backend(FakeBackend::new("driver"));
    let notifications = h.drain();
    assert_eq!(
        notifications
            .iter()
            .filter(|push| matches!(push, Push::FlowClosed(f) if f.state==FlowState::Interrupted))
            .count(),
        1
    );
    h.core
        .handle_backend_event(current, established(7, BROWSER, ep));
    h.core
        .handle_backend_event(old, Event::FlowClosed(stats(7, 99, 100)));
    assert_eq!(h.core.active_flows().len(), 1);
    h.core.tick(now_ms());
    assert_eq!(h.stored_flows()[0].state, FlowState::Interrupted);
    h.core
        .handle_backend_event(current, Event::FlowClosed(stats(7, 1, 2)));
    h.core.tick(now_ms());
    let rows = h.stored_flows();
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .any(|r| r.state == FlowState::Closed && r.bytes_in == 2));
}

#[test]
fn failed_history_writes_have_bounded_retries() {
    let h = Harness::new(Settings::default());
    h.core.handle_event(established(
        1,
        BROWSER,
        tcp_out("10.0.0.1:50100", "192.0.2.1:443"),
    ));
    let mut backlog = FlowRetries::default();
    let mut calls = Vec::new();
    let mut fail = |_: &[FlowInfo], retry: bool| {
        calls.push(retry);
        anyhow::bail!("injected")
    };
    assert_eq!(backlog.write(h.core.active_flows(), &mut fail), 0);
    assert_eq!(backlog.write(vec![], &mut fail), 0);
    assert_eq!(backlog.write(vec![], &mut fail), 0);
    assert_eq!(backlog.write(vec![], &mut fail), 1);
    assert!(backlog.batches.is_empty());
    assert_eq!(calls, [false, true, true, true]);
}
