import Foundation
import SQLite3

var checks = 0
func check(_ ok: Bool, _ label: String) {
    guard ok else { fatalError("FAIL \(label)") }
    checks += 1
}
func rejects(_ label: String, _ operation: () throws -> Void) {
    do { try operation(); fatalError("FAIL \(label)") }
    catch { checks += 1 }
}
func sql(_ db: OpaquePointer?, _ query: String) {
    check(sqlite3_exec(db, query, nil, nil, nil) == SQLITE_OK, "fixture SQL")
}

let now = Date(timeIntervalSince1970: 1_800_000_000)
let sample = Flow(start: now, app: AppID(name: "Fixture", path: "/Testing/App"), transport: "TCP",
                  direction: "出站", ip: "2001:db8::20", port: 443, received: UInt64.max, sent: 0)
func flow(_ age: Double) -> Flow {
    var f = sample
    f.id = UUID()
    f.start = now.addingTimeInterval(-age)
    return f
}

if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--interrupt" {
    // The parent passes its isolated fixture. Leave an uncommitted write for SQLite recovery.
    let url = URL(fileURLWithPath: CommandLine.arguments[2])
    guard url.lastPathComponent == "crash.sqlite", url.deletingLastPathComponent().lastPathComponent.hasPrefix("SkynetTest-")
    else { exit(1) }
    var connection: OpaquePointer?
    guard sqlite3_open_v2(url.path, &connection, SQLITE_OPEN_READWRITE, nil) == SQLITE_OK else { exit(2) }
    sql(connection, "BEGIN IMMEDIATE; DELETE FROM flows; UPDATE history_settings SET days=1")
    _exit(42)
}

func run() throws {
    let fm = FileManager.default
    let dir = fm.temporaryDirectory.appendingPathComponent("SkynetTest-" + UUID().uuidString)
    try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? fm.removeItem(at: dir) }
    let path = dir.appendingPathComponent("crash.sqlite").path
    let archive = dir.appendingPathComponent("history.json")
    let old = flow(86401), edge = flow(86400), fresh = flow(0)
    var lock: OpaquePointer?
    check(sqlite3_open(path, &lock) == SQLITE_OK, "fixture")
    sql(lock, "CREATE TABLE flows (id TEXT PRIMARY KEY, started REAL, keywords TEXT, payload BLOB); CREATE INDEX flows_by_date ON flows(started DESC)")
    defer { sqlite3_close(lock) }
    do {
        let db = try History(path, now: now)
        check(db.retention == .countOnly, "legacy default")
        try db.record([old, edge, fresh], now: now)
        check(try db.find("") == [fresh, edge, old], "legacy data")
        // A replace would trip the insert trigger. Counters and search text
        // must change in place even if their encoded length changes.
        sql(lock, "CREATE TRIGGER no_reinsert BEFORE INSERT ON flows BEGIN SELECT RAISE(ABORT, 'unexpected insert'); END")
        var amended = fresh
        amended.domain = "updated.example.org"
        amended.received = 0
        try db.record([amended], now: now)
        check(try db.find(amended.domain) == [amended], "updated payload and keywords")
        amended.closed = true
        try db.record([amended], now: now)
        check(try db.find(amended.domain) == [amended], "same counters on close")
        try db.record([fresh], now: now)
        check(try db.find(amended.domain).isEmpty, "removed stale search words")
        sql(lock, "DROP TRIGGER no_reinsert")
        var rescheduled = fresh
        rescheduled.start = old.start.addingTimeInterval(-1)
        try db.record([rescheduled], now: now)
        check(try db.find("") == [edge, old, rescheduled], "changed start reindexes the UUID")
        try db.record([fresh], now: now)
        try db.setRetention(.day, now: now)
        check(try db.find("") == [fresh, edge], "inclusive cutoff")
        try db.record([old], now: now)
        check(try db.find("") == [fresh, edge], "late update stays expired")
        try db.expire(now: now.addingTimeInterval(1))
        check(try db.find("") == [fresh], "idle cleanup")
        try db.setRetention(.week, now: now)
        let week = flow(7 * 86400)
        try db.record([week, flow(7 * 86400 + 1)], now: now)
        check(try db.find("") == [fresh, week], "week boundary")
        sql(lock, "BEGIN IMMEDIATE")
        rejects("retention transaction busy") { try db.setRetention(.day, now: now) }
        check(db.retention == .week, "failed change stays inactive")
        var buffer = HistoryBuffer()
        check(buffer.stage([fresh, old]) == 0, "buffer")
        rejects("locked write") { try buffer.drain { try db.record($0, now: now) } }
        check(buffer.pending.count == 2, "failed batch retained")
        sql(lock, "ROLLBACK")
        var latest = fresh
        latest.received = 0
        latest.sent = 400
        latest.closed = true
        check(buffer.stage([latest]) == 0, "update while blocked")
        try buffer.drain { try db.record($0, now: now) }
        check(buffer.pending.isEmpty, "drain success")
        check(try db.find("") == [latest, old, week], "latest counters only")
        check(try db.find("2001:db8").count == 3, "IPv6 history")
        let readOnly = try History(path, readOnly: true)
        rejects("read-only mutation") { try readOnly.clear() }
        check(try readOnly.find("").count == 3, "read-only snapshot")
    }
    let interrupted = Process()
    interrupted.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
    interrupted.arguments = ["--interrupt", path]
    try interrupted.run()
    interrupted.waitUntilExit()
    check(interrupted.terminationStatus == 42, "interrupted transaction")
    let db = try History(path, now: now)
    check(db.retention == .week, "policy persisted across interruption")
    check(try db.find("").count == 3, "committed rows survive")
    try db.setRetention(.month, now: now)
    try db.record([flow(30*86400),flow(30*86400 + 1)], now: now)
    check(try db.find("").count == 4, "30-day boundary")
    try db.setRetention(.countOnly, now: now)
    try db.clear()
    var trial = flow(300)
    trial.trialID = UUID()
    var local = flow(10)
    local.direction = "未知"
    let savedAt = now.addingTimeInterval(1)
    let fixture = HistoryArchive(savedAt: savedAt, flows: [trial, fresh, local])
    try fixture.save(archive)
    let before = try Data(contentsOf: archive)
    let permission = try fm.attributesOfItem(atPath: archive.path)[.posixPermissions] as? NSNumber
    check(permission?.intValue == 0o600, "private file")
    let decoded = try HistoryArchive.open(archive)
    check(decoded.savedAt == savedAt && decoded.flows == [fresh,local,trial], "all sources and full counters")
    check(try db.find("").isEmpty, "archive never restores into history")
    let entries = decoded.flows.map(TrafficEntry.init)
    check(TrafficReport(entries, query: TrafficQuery(period: .hour), now: now).total.count == 0, "exclusive upper time")
    for kind in TrafficSource.allCases {
        let report = TrafficReport(entries, query: TrafficQuery(source: kind, period: .hour), now: decoded.savedAt)
        check(report.total.count == 1, "archive scope and relative time")
    }
    rejects("invalid version") { try HistoryArchive(version: 99, savedAt: now, flows: []).save(archive) }
    rejects("duplicate id") { try HistoryArchive(savedAt: now, flows: [fresh,fresh]).save(archive) }
    rejects("invalid target") { try fixture.save(URL(fileURLWithPath: path)) }
    check(try Data(contentsOf: archive) == before, "earlier archive unchanged")
    let bad = dir.appendingPathComponent("bad.json")
    try before.prefix(64).write(to: bad)
    rejects("truncated file") { _ = try HistoryArchive.open(bad) }
    let handle = try FileHandle(forWritingTo: bad)
    try handle.truncate(atOffset: UInt64(HistoryArchive.maxBytes + 1))
    try handle.close()
    rejects("oversized file") { _ = try HistoryArchive.open(bad) }
    let rows = (0..<25_000).map { flow(Double($0 % 5)) }
    var pending = HistoryBuffer()
    check(pending.stage(rows) == 15_000, "bounded retry queue")
    let expected = Array(rows.sorted(by: History.newer).prefix(History.limit))
    check(Set(pending.pending.keys) == Set(expected.map(\.id)), "buffer preserves newest")
    let start = Date()
    for i in stride(from: 0, to: rows.count, by: 500) {
        try db.record(Array(rows[i..<(i+500)]), now: now)
    }
    let elapsed = Date().timeIntervalSince(start)
    let list = try db.find("", limit: Int.max)
    check(list == expected, "capacity and stable ties")
    try HistoryArchive(savedAt: now, flows: list).save(archive)
    check(try HistoryArchive.open(archive).flows == list, "10k archive roundtrip")
    try db.clear()
    check(try db.find("").isEmpty, "clear")
    check(try HistoryArchive.open(archive).flows.count == History.limit, "independent archive")
    var state = CaptureState()
    check(state.transition(.sleep) && state.paused, "sleep pauses")
    check(!state.transition(.resign), "one pause for two reasons")
    check(!state.transition(.wake) && state.paused, "wake with inactive session")
    check(!state.transition(.sleep), "still paused")
    check(!state.transition(.activate) && state.paused, "reactivate while sleeping")
    check(state.transition(.wake) && !state.paused, "resume only when both ready")
    check(!state.transition(.activate), "duplicate activation")
    check(state.transition(.wake) && !state.paused, "wake without prior sleep")
    check(state.transition(.resign) && state.transition(.activate) && !state.paused, "user switch")
    print("PASS \(checks) storage checks, 25000 writes in \(Int(elapsed*1000)) ms, 10000 retained")
}
try run()
