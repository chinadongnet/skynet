import SwiftUI
import SQLite3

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
    var deliver: ((Batch?, Bool) -> Void)?
    var sendBatch = false
    override func readEnabled(_ completion: @escaping (Result<Bool, Error>) -> Void) {
        completions.append(completion)
    }
    override func poll(policy: Policy, answers: [UUID: Bool], receive: @escaping (Batch?, Bool) -> Void) {
        deliver = receive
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
// On macOS a same-process SQLITE_OPEN_READONLY reader holding a shared lock
// can cause BEGIN IMMEDIATE on the writer to fail with SQLITE_IOERR_LOCK.
// Only observe the test's existing temporary database. Never create or migrate it.
final class FixtureReader {
    private let db: OpaquePointer
    init(_ directory: URL) throws {
        let path = directory.appendingPathComponent("connections.sqlite").path
        var handle: OpaquePointer?
        guard sqlite3_open_v2(path, &handle, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK, let handle else {
            sqlite3_close(handle)
            throw CocoaError(.fileReadUnknown)
        }
        db = handle
        sqlite3_busy_timeout(db, 1000)
        guard sqlite3_exec(db, "PRAGMA query_only=ON", nil, nil, nil) == SQLITE_OK else {
            throw failure
        }
    }
    deinit { sqlite3_close(db) }
    private var failure: NSError {
        NSError(domain: "FixtureReader", code: Int(sqlite3_extended_errcode(db)),
                userInfo: [NSLocalizedDescriptionKey: String(cString: sqlite3_errmsg(db))])
    }
    func rows() throws -> [Flow] {
        var statement: OpaquePointer?
        let sql = "SELECT payload FROM flows ORDER BY started DESC, id DESC"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { throw failure }
        defer { sqlite3_finalize(statement) }
        var result = [Flow]()
        let decoder = JSONDecoder()
        while true {
            let rc = sqlite3_step(statement)
            if rc == SQLITE_DONE { return result }
            guard rc == SQLITE_ROW, let bytes = sqlite3_column_blob(statement, 0) else { throw failure }
            let data = Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, 0)))
            result.append(try decoder.decode(Flow.self, from: data))
        }
    }

    func checkLocking() throws {
        // Hold a real read transaction while another connection reserves the writer lock.
        check(sqlite3_exec(db, "DELETE FROM flows WHERE 0", nil, nil, nil) == SQLITE_READONLY,
              "fixture reader cannot write")
        var writer: OpaquePointer?
        defer { sqlite3_close(writer) }
        check(sqlite3_open_v2(sqlite3_db_filename(db, "main"), &writer, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK,
              "open second connection to fixture")
        guard sqlite3_exec(db, "BEGIN", nil, nil, nil) == SQLITE_OK else { throw failure }
        defer { sqlite3_exec(db, "ROLLBACK", nil, nil, nil) }
        _ = try rows()
        check(sqlite3_exec(writer, "BEGIN IMMEDIATE; ROLLBACK", nil, nil, nil) == SQLITE_OK,
              "reader does not prevent writer from reserving a lock")
    }
}

func test(_ label: String, supported: Bool = true,
          _ exercise: (Monitor, TestFilter, FixtureReader) throws -> Void) throws {
    let id = "SkynetStartup-" + UUID().uuidString
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(id)
    defer { try? FileManager.default.removeItem(at: dir) }
    let filter = TestFilter()
    filter.supported = supported
    let monitor = Monitor(directory: dir, defaults: UserDefaults(suiteName: id)!, filter: filter)
    check(waitUntil { monitor.retention != nil }, "isolated database opened")
    let history = try FixtureReader(dir)
    try exercise(monitor, filter, history)
    check(monitor.storageIssue.isEmpty && monitor.error.isEmpty, label)
}
func noSample() -> Bool { began.wait(timeout: .now()) == .timedOut }

try test("delayed startup") { monitor, filter, history in
    try history.checkLocking()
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
    check(try history.rows().isEmpty, "delayed enabled read never writes a snapshot")
    filter.sendBatch = true
    check(waitUntil { monitor.online }, "extension first batch")
    check(waitUntil { (try? history.rows().count) == 1 }, "system record reaches SQLite")
    let rows = try history.rows()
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
    check(try history.rows().isEmpty && noSample(), "timeout leaves storage clean")
}
try test("disabled") { monitor, filter, history in
    release.signal()
    filter.reply(.success(false))
    check(began.wait(timeout: .now() + 1) == .success, "first local sample starts promptly")
    check(waitUntil { (try? history.rows().count) == 1 }, "local storage enabled")
    check(monitor.source == .local && monitor.live == [fixture] && filter.polls == 0, "local capture works")
    NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.willSleepNotification, object: nil)
    NSWorkspace.shared.notificationCenter.post(name: NSWorkspace.didWakeNotification, object: nil)
    check(monitor.source == .checking, "wake cannot reuse disabled state")
    filter.reply(.success(true))
    check(noSample() && monitor.configured, "enabled while asleep")
    check(try history.rows() == [fixture], "legitimate historical snapshots retained")
}
try test("local-only build", supported: false) { monitor, filter, history in
    release.signal()
    check(began.wait(timeout: .now() + 1) == .success, "local-only build starts immediately")
    check(waitUntil { (try? history.rows().count) == 1 }, "local-only storage")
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
    check(try history.rows().isEmpty, "no stale write after resume")
}
try test("independent live feed") { monitor, filter, history in
    filter.reply(.success(true))
    guard let receive = filter.deliver else { fatalError("no active poll") }
    func send(_ rows: [Flow], snapshot: Bool = false, lost: Int = 0, enabled: Bool = false) {
        filter.diagnostic("")
        receive(Batch(flows: rows, lost: lost, enabled: enabled, snapshot: snapshot), snapshot)
    }
    var flow = fixture
    flow.direction = "出站"
    var second = flow
    second.id = UUID()
    second.start = flow.start.addingTimeInterval(-1)
    monitor.selectedPage = .history
    send([second, flow], snapshot: true)
    let feed = monitor.feed
    check(monitor.live == [flow, second] && feed.count.value == 2, "initial order and count")
    var global = 0, table = 0, menu = 0
    let subscriptions = [
        monitor.objectWillChange.sink { global += 1 },
        feed.objectWillChange.sink { table += 1 },
        feed.count.objectWillChange.sink { menu += 1 }
    ]
    defer { withExtendedLifetime(subscriptions) {} }
    for _ in 0..<100 { send([]) }
    check(global == 0 && table == 0 && menu == 0, "empty heartbeats do not publish")
    for i in 1...100 {
        flow.received = UInt64(i)
        send([flow])
    }
    check(global == 0 && table == 0 && menu == 0, "hidden updates stay isolated")
    check(waitUntil { (try? history.rows().first?.received) == 100 }, "hidden counters still saved")
    monitor.selectedPage = .live
    let before = global
    feed.setVisible(true)
    feed.setVisible(true)
    check(table == 1 && monitor.live == [flow, second], "resume once with latest counters")
    send([flow])
    send([second, flow], snapshot: true)
    check(table == 1 && global == before && menu == 0, "identical snapshot and delta suppressed")
    second.sent = 12
    send([second])
    check(table == 2 && monitor.live == [flow, second], "counter changes reuse sorted order")
    second.start = flow.start.addingTimeInterval(1)
    send([second])
    check(table == 3 && monitor.live == [second, flow], "updated start invalidates order")
    second.closed = true
    send([second])
    send([second])
    check(table == 4 && menu == 1 && feed.count.value == 1 && monitor.live == [flow], "close once")
    check(global == before, "visible stream does not refresh entire app")
    feed.setVisible(false)
    send([], snapshot: true)
    check(table == 4 && menu == 2 && feed.count.value == 0, "snapshot reconciles while hidden")
    feed.setVisible(true)
    check(table == 5 && monitor.live.isEmpty, "no stale rows on restore")
    send([], lost: 3, enabled: true)
    check(global > before && monitor.lost == 3 && monitor.confirmed, "real status changes reach dashboard")
    filter.diagnostic("offline")
    let issue = global
    filter.diagnostic("offline")
    check(global == issue && monitor.connectionIssue == "offline", "same diagnostic suppressed")
    send([])
    check(monitor.connectionIssue.isEmpty && !monitor.confirmed, "connection recovery published")
    receive(nil, false)
    check(!monitor.online && monitor.pending.isEmpty, "disconnect resets online status")
}

try test("report lifecycle") { monitor, filter, history in
    filter.reply(.success(true))
    guard let send = filter.deliver else { fatalError("no active poll") }
    var flow = fixture
    flow.direction = "出站"
    flow.start = Date().addingTimeInterval(-90)
    send(Batch(flows: [flow], lost: 0, enabled: false, snapshot: true), true)
    monitor.query(reload: true)
    check(waitUntil { !monitor.querying } && monitor.report.total.reports == [.prolonged: 1],
          "waiting requires a matching live flow and sqlite row")
    let frozen = monitor.report.asOf
    let archive = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString).appendingPathExtension("json")
    defer { try? FileManager.default.removeItem(at: archive) }
    try HistoryArchive(savedAt: frozen, flows: [flow]).save(archive)
    monitor.selectedPage = .settings
    monitor.openArchive(archive)
    check(waitUntil { monitor.archiveName != nil && !monitor.storageBusy }, "isolated archive opens")
    monitor.query()
    check(waitUntil { !monitor.querying } && monitor.report.total.reports == [.unknown: 1],
          "archive never borrows activity from identical live ID")
    monitor.closeArchive()
    check(waitUntil { !monitor.querying } && monitor.report.total.reports == [.prolonged: 1], "return to live history")
    let asOf = monitor.report.asOf
    flow.closed = true
    flow.received = 19
    flow.sent = 0
    send(Batch(flows: [flow], lost: 0, enabled: false, snapshot: false), false)
    monitor.criteria.byteState = .prolonged
    check(waitUntil { !monitor.querying } && monitor.report.total.count == 1 && monitor.report.asOf == asOf,
          "intervening close cannot change frozen status")
    monitor.query(reload: true)
    check(waitUntil { !monitor.querying } && monitor.report.entries.isEmpty, "refresh observes final report")
    monitor.criteria.byteState = .final
    check(waitUntil { !monitor.querying } && monitor.report.total.received == 19 && monitor.report.total.sentReports == 1,
          "late close counted once")
    check(try history.rows() == [flow], "SQLite replaces waiting row with closed row")
}


print("PASS \(checks) startup, source-transition and live refresh checks")
