import Foundation

var checks = 0
func check(_ ok: Bool, _ message: String) {
    checks += 1
    if !ok { fatalError("FAIL \(message)") }
}
let db = try History(":memory:")
let base = Date(timeIntervalSince1970: 1_800_000_000)
let now = base.addingTimeInterval(86400)
var cal = Calendar(identifier: .gregorian)
cal.timeZone = TimeZone(secondsFromGMT: 0)!
let app = AppID(name: "Browser", path: "/Apps/Browser", key: "key-a")
let a = Flow(start: base, app: app, transport: "TCP", direction: "出站", ip: "1.1.1.1",
             port: 443, domain: "API.Example.com.", received: 100, sent: 5)
var b = Flow(start: base.addingTimeInterval(3600), app: app, transport: "UDP", direction: "出站",
             ip: "1.1.1.1", port: 443, outcome: .block, received: 0)
b.domainHint = DomainHint(name: "api.example.com", origin: .dnsAnswer)
var other = a
other.id = UUID()
other.start = now
other.app.key = "key-b"
other.outcome = .timeout
other.direction = "入站"
other.domain = ""
other.received = nil
var queryName = a
queryName.id = UUID()
queryName.port = 53
queryName.received = nil
var trial = a
trial.id = UUID()
trial.trialID = UUID()
var local = a
local.id = UUID()
local.direction = "未知"
try db.record([a,b,other,queryName,trial,local])
var updated = a
updated.received = 250
updated.sent = 80
try db.record([updated])
let snapshot = try db.find("", limit: 10_000).map(TrafficEntry.init)
func report(_ q: TrafficQuery = TrafficQuery()) -> TrafficReport {
    TrafficReport(snapshot, query: q, now: now, calendar: cal)
}
let all = report()
check(all.total.count == 4 && all.retained == 6, "exclude trials and snapshots")
check(all.total.received == 250 && all.total.sent == 90, "cumulative upsert")
check(all.total.receivedReports == 2 && all.total.sentReports == 3, "zero vs missing")
check(all.total.denied == 2 && all.total.inferred == 1, "timeout and rejection")
check(all.groups.count == 2 && all.groups[0].key.detail == "key-a", "same display name, distinct keys")
check(all.domains.eligible == 2 && all.domains.known == 2, "domain denominator")
var q = TrafficQuery()
q.source = .snapshots
check(report(q).entries.map(\.flow) == [local], "local only")
q.source = .trials
check(report(q).entries.map(\.flow) == [trial] && report(q).domains.total == 0, "trial only")
q = TrafficQuery()
q.group = .domain
let domains = report(q)
check(domains.groups.count == 3, "separate query, missing and service")
check(domains.groups[0].count == 2 && domains.groups[0].inferred == 1, "normalized host and hint")
q.focus = domains.groups[0].key
check(report(q).total.count == 2, "drilldown")
q.application = "BROWS"
q.domain = "Example.cOm"
q.transport = "UDP"
q.port = "443"
q.term = "KEY-A"
q.direction = "出站"
q.outcome = "拒绝"
q.origin = .dns
check(report(q).entries.map(\.flow) == [b], "multi-condition AND")
q.port = "53"
check(report(q).total.count == 0, "one constraint fails")
q.port = "70000"
check(q.validation != nil && report(q).entries.isEmpty, "invalid port")
q = TrafficQuery()
q.period = .custom
q.lower = base
q.upper = b.start
check(report(q).total.count == 2, "inclusive start exclusive end")
q.upper = base
check(q.validation != nil && report(q).entries.isEmpty, "invalid time range")
q.period = .day
check(report(q).total.count == 3, "last 24h")
q = TrafficQuery()
q.group = .hour
q.order = .newest
check(report(q).groups.count == 3 && report(q).groups.first?.latest == now, "hour order")
q.group = .day
check(report(q).groups.count == 2, "calendar days")
q.order = .denied
for mode in TrafficGroup.allCases {
    q.group = mode
    let rows = report(q).groups
    check(rows.reduce(0) { $0 + $1.received } == all.total.received && rows.reduce(0) { $0 + $1.sent } == all.total.sent, "group totals")
    check(rows.reduce(0) { $0 + $1.count } == 4, "group cardinality")
}
var odd = a
odd.app.name = "  =2+2,\"hi\"\nthere"
odd.received = UInt64.max
let two = TrafficReport([TrafficEntry(odd),TrafficEntry(b),TrafficEntry(odd)], query: TrafficQuery(), now: now)
check(two.total.received == UInt128(UInt64.max)*2, "wide counters")
let csv = String(decoding: two.csv(summary: false), as: UTF8.self)
check(csv.hasPrefix("\u{FEFF}") && csv.contains("\"'  =2+2,\"\"hi\"\"\nthere\""), "spreadsheet safety")
check(csv.contains("\"0\",\"\",\"扩展连接\""), "zero and missing stay distinct")
check(String(decoding: domains.csv(summary: true), as: UTF8.self).contains("查询 · api.example.com"), "query label")
let many = (0..<613).map { _ -> Flow in var f = a; f.id = UUID(); return f }
try db.clear()
try db.record(many)
let listings = try db.find("", limit: 10_000)
var streamed = try db.mapRows("", limit: 10_000, transform: TrafficEntry.init)
check(streamed.map(\.flow) == listings, "direct decode preserves order and content")
let results = TrafficReport(streamed, query: TrafficQuery(), now: now)
streamed.removeAll()
check(results.entries.first?.flow == listings.first && results.entries.last?.flow == listings.last,
      "match indices retain their immutable snapshot")
print("match slot bytes=\(MemoryLayout<Int>.stride) entry bytes=\(MemoryLayout<TrafficEntry>.stride)")
check(results.pages == 7 && results.page(6).count == 13, "last partial page")
check(results.page(-1).isEmpty && results.page(7).isEmpty, "out of bounds")
let ids = (0..<results.pages).flatMap { results.page($0).map { $0.id.uuidString } }
check(ids == many.map { $0.id.uuidString }.sorted(by: >), "equal-time stable order")
check(results.total.received == 61_300 && results.total.sent == 3065, "whole snapshot")
check(String(decoding: results.csv(summary: false), as: UTF8.self).components(separatedBy: "\r\n").count == 615, "all 613 rows")
try db.clear()
check(try db.find("").isEmpty && results.page(0).count == 100, "independent snapshot")
let distinctApps = (0..<25).map { i -> TrafficEntry in
    var row = a
    row.id = UUID()
    row.app = AppID(name: "Example-\(i)", key: "example-\(i)")
    return TrafficEntry(row)
}
let grouped = TrafficReport(distinctApps, query: TrafficQuery(), now: now)
check(grouped.groupPages == 3 && grouped.groupPage(2).count == 1, "partial group page")
check(grouped.groupPage(-1).isEmpty && grouped.groupPage(3).isEmpty, "invalid group pages")
check((0..<grouped.groupPages).flatMap { grouped.groupPage($0).map(\.id) } == grouped.groups.map(\.id),
      "no missing or repeated groups")
check(TrafficReport().groupPages == 1 && TrafficReport().groupPage(0).isEmpty, "empty groups")
check(TrafficReport(Array(distinctApps.prefix(12)), query: TrafficQuery(), now: now).groupPages == 1,
      "exact boundary")
check(String(decoding: grouped.csv(summary: true), as: UTF8.self).components(separatedBy: "\r\n").count == 27,
      "all summary rows exported across pages")

// A retained row without a close event is not proof of a live connection.
do {
    var idle = a
    idle.start = now.addingTimeInterval(-60)
    idle.received = nil
    idle.sent = nil
    let active = [idle.id: idle.start]
    func capture(_ f: Flow, _ q: TrafficQuery = TrafficQuery(), _ date: Date = now) -> TrafficReport {
        TrafficReport([TrafficEntry(f)], query: q, now: date, activeStarts: active)
    }
    check(capture(idle, TrafficQuery(), now.addingTimeInterval(-0.001)).byteState(idle) == .waiting,
          "under 60 seconds")
    let waiting = capture(idle)
    check(waiting.byteState(idle) == .prolonged, "inclusive waiting threshold")
    check(waiting.total.receivedReports == 0 && waiting.total.sentReports == 0, "no synthetic zero")
    let archived = TrafficReport([TrafficEntry(idle)], query: TrafficQuery(), now: now)
    check(archived.byteState(idle) == .unknown, "no activity claim from archive or disconnected feed")
    var changed = idle
    changed.start = base
    check(capture(changed).byteState(changed) == .unknown, "reused ID with another start")
    for outcome in [Outcome.ask, .block, .timeout] {
        changed = idle
        changed.outcome = outcome
        check(capture(changed).byteState(changed) == .excluded, "no expected report for decision")
    }
    check(waiting.byteState(local) == .excluded, "local snapshot")
    var late = idle
    late.sent = 0
    check(capture(late).byteState(late) == .partial, "one-sided zero")
    late.closed = true
    check(capture(late).byteState(late) == .incomplete, "missing close counter")
    late.sent = nil
    check(capture(late).byteState(late) == .incomplete, "missing both at close")
    late.received = 0
    late.sent = 0
    late.closed = false
    check(capture(late).byteState(late) == .cumulative, "both counts zero are valid")
    late.closed = true
    let final = capture(late)
    check(final.byteState(late) == .final && final.total.sentReports == 1, "late close zero")
    check(waiting.entries.first?.flow.received == nil && waiting.total.reports == [.prolonged: 1], "frozen snapshot")
    var filter = TrafficQuery(transport: "TCP", byteState: .prolonged)
    check(capture(idle, filter).total.count == 1 && capture(late, filter).total.count == 0, "status filter")
    filter.transport = "UDP"
    check(capture(idle, filter).total.count == 0, "compose report and transport filters")
    check(String(decoding: waiting.csv(summary: false), as: UTF8.self).contains(ByteReportState.prolonged.rawValue),
          "export uses fixed observation time")
    let summary = String(decoding: final.csv(summary: true), as: UTF8.self)
    check(summary.contains("已有关闭报告") && summary.hasSuffix(",\"1\",\"0\",\"0\"\r\n"), "summary counts")
    check(all.total.reports.values.reduce(0,+) == all.total.count && all.groups.allSatisfy {
        $0.reports.values.reduce(0,+) == $0.count
    }, "one lifecycle category per row")
}

// Saturate ordinary updates. Closing flows have no later snapshot to recover from.
do {
    var queue = FlowChanges()
    var f = a
    for _ in 0..<FlowChanges.capacity {
        f.id = UUID()
        precondition(queue.publish(f))
    }
    let existing = f.id
    f.id = UUID()
    check(!queue.publish(f), "full queue refuses new ordinary update")
    f.closed = true
    f.outcome = .block
    check(!queue.publish(f), "denials cannot consume terminal reserve")
    f.outcome = .monitor
    f.sent = nil
    check(!queue.publish(f), "reserve requires a complete report")
    f.sent = 0
    f.received = 0
    let first = f.id
    for _ in 0..<FlowChanges.terminalReserve {
        precondition(queue.publish(f))
        f.id = UUID()
    }
    check(!queue.publish(f), "reserve is bounded")
    f.id = existing
    check(queue.publish(f) && queue.rows[existing]?.closed == true, "known IDs update even at capacity")
    f.id = UUID()
    f.closed = false
    f.outcome = .ask
    check(queue.publish(f), "pending decisions retain priority")
    queue.includeSnapshot([a.id: a])
    check(queue.rows[first]?.sent == 0 && queue.rows[first]?.closed == true && queue.rows[a.id] == a,
          "full resync preserves terminal and active rows")
    queue.clear()
    check(queue.rows.isEmpty && queue.publish(a), "new poll resets capacity")
}


do {
    var missing = a
    missing.received = nil
    missing.sent = nil
    var zero = missing
    zero.received = 0
    zero.sent = 0
    check(missing.needsDelivery(after: nil), "first delivery")
    check(zero.needsDelivery(after: missing), "zero is a valid first report")
    check(!zero.needsDelivery(after: zero), "identical counters skipped")
    var changed = zero
    changed.domain = "changed.example.org"
    check(changed.needsDelivery(after: zero), "same counters, new host")
    changed = zero
    changed.closed = true
    check(changed.needsDelivery(after: zero), "equal counters do not hide a close")
    check(changed.needsDelivery(after: nil), "terminal without active row")
    var baseline = DomainCounts()
    for item in snapshot where item.source == .network { baseline.add(item.flow) }
    check(baseline.direct == all.domains.direct && baseline.eligibleDirect == all.domains.eligibleDirect &&
          baseline.dnsHints == all.domains.dnsHints && baseline.excluded == all.domains.excluded,
          "cached evidence has same classification as raw flows")
}
print("PASS \(checks) traffic checks")

if CommandLine.arguments.count == 3, CommandLine.arguments[1] == "--read-only" {
    let live = try History(CommandLine.arguments[2], readOnly: true)
    let began = Date()
    let raw = try live.find("", limit: 10_000)
    let dataset = raw.map(TrafficEntry.init)
    let loaded = Date()
    let prod = raw.filter { $0.trialID == nil && $0.direction != "未知" }
    for mode in TrafficGroup.allCases {
        let r = TrafficReport(dataset, query: TrafficQuery(group: mode), now: began)
        check(r.total.reports.values.reduce(0,+) == prod.count && r.groups.allSatisfy {
            $0.reports.values.reduce(0,+) == $0.count
        }, "device status partition")
        check(r.total.count == prod.count, "device scope")
        check((0..<r.groupPages).flatMap { r.groupPage($0).map(\.id) } == r.groups.map(\.id),
              "device group paging")
        check(r.groups.reduce(0) { $0 + $1.received } == prod.reduce(UInt128(0)) { $0 + UInt128($1.received ?? 0) }, "device rx")
        check(r.groups.reduce(0) { $0 + $1.sent } == prod.reduce(UInt128(0)) { $0 + UInt128($1.sent ?? 0) }, "device tx")
        check((0..<r.pages).flatMap { r.page($0).map(\.id) } == prod.map(\.id), "device paging")
        print("PASS \(mode.rawValue) groups=\(r.groups.count) flows=\(r.total.count) pages=\(r.pages) rx=\(r.total.received) tx=\(r.total.sent) rxKnown=\(r.total.receivedReports) txKnown=\(r.total.sentReports)")
    }
    print("retained=\(raw.count) load_ms=\(Int(loaded.timeIntervalSince(began)*1000)) four_reports_ms=\(Int(Date().timeIntervalSince(loaded)*1000))")
}
