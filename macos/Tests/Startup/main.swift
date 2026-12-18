import SwiftUI

// Reuse the app's real timer, configuration coordinator, worker and SQLite store.
// Only the OS callbacks, network session, lsof source and view types are fixtures.
enum Page { case live, settings, history; var usesReport: Bool { self == .history } }
struct PromptView: View { let model: Monitor; var body: some View { EmptyView() } }
struct RulePreview {}

let fixture = Flow(app: AppID(name: "Fixture"), transport: "TCP", ip: "192.0.2.7", port: 443)
let began = DispatchSemaphore(value: 0)
let release = DispatchSemaphore(value: 0)
struct Observer {
    func sample() -> (flows: [Flow], failure: String?) {
        began.signal()
        _ = release.wait(timeout: .now() + 3)
        return ([fixture], nil)
    }
}
final class TestFilter: SystemFilter {
    var supported = true
    override var available: Bool { supported }
    var completions = [(Result<Bool, Error>) -> Void]()
    var timeout: TimeInterval = 10
    override var readTimeout: TimeInterval { timeout }
    var polls = 0
    var sendBatch = false
    override func readEnabled(_ completion: @escaping (Result<Bool, Error>) -> Void) {
        completions.append(completion)
    }
    override func poll(policy: Policy, answers: [UUID: Bool], receive: @escaping (Batch?, Bool) -> Void) {
        polls += 1
        guard sendBatch else { return }
        sendBatch = false
        var flow = fixture
        flow.id = UUID()
        flow.direction = "出站"
        flow.received = 42
        receive(Batch(flows: [flow], lost: 0, enabled: false, snapshot: true), true)
    }
    func reply(_ result: Result<Bool, Error>) {
        check(completions.count == 1, "exactly one pending read")
        completions.removeFirst()(result)
        spin(0.08)
    }
}
var checks = 0
func check(_ condition: Bool, _ message: String) {
    guard condition else { fatalError("FAIL \(message)") }
    checks += 1
}
func spin(_ seconds: Double) { RunLoop.current.run(until: Date().addingTimeInterval(seconds)) }
func waitUntil(_ condition: () -> Bool, timeout: Double = 3) -> Bool {
    let until = Date().addingTimeInterval(timeout)
    while !condition() && Date() < until { spin(0.02) }
    return condition()
}
func test(_ label: String, supported: Bool = true,
          _ exercise: (Monitor, TestFilter, History) throws -> Void) throws {
    let id = "SkynetStartup-" + UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    defer { try? FileManager.default.removeItem(at: dir) }
    let filter = TestFilter()
    filter.supported = supported
    let monitor = Monitor(directory: dir, defaults: UserDefaults(suiteName: id)!, filter: filter)
    check(waitUntil { monitor.retention != nil }, "isolated database opened")
    let history = try History(dir.appendingPathComponent("connections.sqlite").path, readOnly: true)
    try exercise(monitor, filter, history)
    check(monitor.storageIssue.isEmpty && monitor.error.isEmpty, label)
}
func noSample() -> Bool { began.wait(timeout: .now()) == .timedOut }

try test("delayed startup") { monitor, filter, history in
    spin(2.15)
    check(monitor.source == .checking && !monitor.online, "pending across multiple timer ticks")
    check(noSample() && monitor.live.isEmpty, "no speculative lsof")
    filter.load()
    filter.reply(.success(false))
    check(monitor.source == .checking && noSample(), "discard superseded disabled response")
    filter.reply(.failure(CocoaError(.fileReadUnknown)))
    check(!monitor.preferenceIssue.isEmpty && monitor.source == .checking, "show failure while paused")
    check(waitUntil({ !filter.completions.isEmpty }, timeout: 7), "automatic retry")
    check(noSample() && filter.polls == 0, "no local or extension activity throughout failure")
    filter.reply(.success(true))
    check(monitor.preferenceIssue.isEmpty && monitor.configured && !monitor.online, "enabled awaits handshake")
    check(filter.polls > 0 && noSample(), "extension unavailable does not imply local")
    check(try history.find("").isEmpty, "delayed enabled read never writes a snapshot")
    filter.sendBatch = true
    check(waitUntil { monitor.online }, "extension first batch")
    check(waitUntil { (try? history.find("").count) == 1 }, "system record reaches SQLite")
    let rows = try history.find("")
    check(rows.first?.direction == "出站" && rows.first?.received == 42, "only extension data")
    filter.load()
    filter.reply(.success(true))
    check(monitor.online, "routine refresh preserves session")
}
try test("timeout") { monitor, filter, history in
    filter.timeout = 0.2
    filter.load()
    filter.reply(.success(false))
    let late = filter.completions.removeFirst()
    check(waitUntil { !monitor.preferenceIssue.isEmpty }, "hung read times out")
    check(noSample() && monitor.source == .checking, "timeout does not authorize local capture")
    filter.timeout = 10
    filter.load()
    filter.reply(.success(true))
    late(.success(false))
    spin(0.1)
    check(monitor.source == .system && monitor.preferenceIssue.isEmpty, "ignore timed-out reply")
    check(try history.find("").isEmpty && noSample(), "timeout leaves storage clean")
}
try test("disabled") { monitor, filter, history in
    release.signal()
    filter.reply(.success(false))
    check(began.wait(timeout: .now() + 1) == .success, "first local sample starts promptly")
    check(waitUntil { (try? history.find("").count) == 1 }, "local storage enabled")
    check(monitor.source == .local && monitor.live == [fixture] && filter.polls == 0, "local capture works")
    NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
    NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
    check(monitor.source == .checking, "wake cannot reuse disabled state")
    filter.reply(.success(true))
    check(noSample() && monitor.configured, "enabled while asleep")
    check(try history.find("") == [fixture], "legitimate historical snapshots retained")
}
try test("local-only build", supported: false) { monitor, filter, history in
    release.signal()
    check(began.wait(timeout: .now() + 1) == .success, "local-only build starts immediately")
    check(waitUntil { (try? history.find("").count) == 1 }, "local-only storage")
    check(monitor.source == .local && filter.completions.isEmpty, "no OS preferences required")
}
try test("in-flight result and wake") { monitor, filter, history in
    filter.reply(.success(false))
    check(began.wait(timeout: .now() + 1) == .success, "sample in flight")
    filter.load()
    check(monitor.source == .checking, "change invalidates prior local epoch")
    release.signal()
    filter.reply(.success(true))
    check(monitor.configured && monitor.live.isEmpty, "late local response suppressed")
    let center = NSWorkspace.shared.notificationCenter
    func event(_ name: Notification.Name) { center.post(name: name, object: nil) }
    event(NSWorkspace.willSleepNotification)
    event(NSWorkspace.sessionDidResignActiveNotification)
    event(NSWorkspace.didWakeNotification)
    check(monitor.status == "已暂停采样" && filter.completions.isEmpty, "inactive user remains paused")
    event(NSWorkspace.sessionDidBecomeActiveNotification)
    check(monitor.source == .checking && !monitor.online, "revalidate after resume")
    filter.reply(.success(true))
    check(monitor.configured && noSample(), "no fallback on resume")
    check(try history.find("").isEmpty, "no stale write after resume")
}
print("PASS \(checks) startup and source-transition checks")
