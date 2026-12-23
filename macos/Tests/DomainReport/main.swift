import Foundation
import SQLite3

func fail(_ reason: String) -> Never {
    FileHandle.standardError.write(Data((reason + "\n").utf8))
    exit(1)
}

let args = CommandLine.arguments
let clock = ISO8601DateFormatter()
guard args.count == 4 || (args.count == 5 && args[4] == "--replay"),
      let start = clock.date(from: args[2]), let end = clock.date(from: args[3]), start < end else {
    fail("Usage: domain-report.sh DB START_ISO8601 END_ISO8601 [--replay]")
}
let replay = args.count == 5
var db: OpaquePointer?
guard sqlite3_open_v2(args[1], &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK else { fail("Cannot read database") }
defer { sqlite3_close(db) }
sqlite3_busy_timeout(db, 3000)
let sql = "SELECT payload FROM flows WHERE started >= ? AND started < ? ORDER BY started, id"
var statement: OpaquePointer?
guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK else { fail("Cannot read flows") }
defer { sqlite3_finalize(statement) }
sqlite3_bind_double(statement, 1, start.timeIntervalSince1970)
sqlite3_bind_double(statement, 2, end.timeIntervalSince1970)
var stats = DomainCounts(), cache = DomainCache(), legacy = 0
let decoder = JSONDecoder()
var proxyRange = DomainCounts(), port3478 = DomainCounts()
var protocols = [String: DomainCounts](), proxyProtocols = [String: DomainCounts]()
var gaps = [DomainGap: Int]()
var predictions = 0, mismatches = 0
while true {
    let result = sqlite3_step(statement)
    if result == SQLITE_DONE { break }
    guard result == SQLITE_ROW, let ptr = sqlite3_column_blob(statement, 0),
          var flow = try? decoder.decode(Flow.self, from: Data(bytes: ptr, count: Int(sqlite3_column_bytes(statement, 0))))
    else { fail("Incomplete or unreadable history") }
    if flow.trialID != nil || flow.domainScope == .snapshot { continue }
    if flow.domainSchema != 1 { legacy += 1 }
    if replay {
        let time = flow.start.timeIntervalSince1970
        if let expected = flow.namedHost, flow.domainScope == .eligible {
            var masked = flow
            masked.domain = ""
            cache.apply(&masked, now: time)
            if let predicted = masked.domainHint {
                predictions += 1
                if predicted.name != expected { mismatches += 1 }
            }
        }
        cache.apply(&flow, now: time)
    }
    stats.add(flow)
    if let gap = DomainGap.classify(flow) { gaps[gap, default: 0] += 1 }
    if flow.port == 3478 { port3478.add(flow) }
    if flow.proxyRange {
        proxyRange.add(flow)
        proxyProtocols[flow.transport, default: DomainCounts()].add(flow)
    }
    protocols[flow.transport, default: DomainCounts()].add(flow)
}
guard stats.total > 0 else { fail("No retained extension records in that interval") }
guard gaps.values.reduce(0, +) == stats.eligible - stats.known else { fail("Inconsistent unknown domain counts") }
let ratio = DomainCounts.ratio
print("mode=\(replay ? "replay (prior names only)" : "recorded") legacy=\(legacy) total=\(stats.total)")
print("raw_nonempty=\(ratio(stats.original,stats.total)) direct=\(ratio(stats.direct,stats.total)) all_with_hints=\(ratio(stats.covered,stats.total))")
print("eligible_direct=\(ratio(stats.eligibleDirect,stats.eligible)) eligible_with_hints=\(ratio(stats.known,stats.eligible))")
print("dns_answers=\(stats.dnsHints) prior_flows=\(stats.priorHints) eligible_unknown=\(stats.eligible-stats.known)")
let groups = DomainGap.allCases.map { "\($0.rawValue)=\(gaps[$0, default: 0])" }
print("unknown_by_group " + groups.joined(separator: " "))
print("198.18/15 direct=\(ratio(proxyRange.eligibleDirect,proxyRange.eligible)) with_hints=\(ratio(proxyRange.known,proxyRange.eligible)) dns_answers=\(proxyRange.dnsHints)")
print("port_3478 eligible=\(ratio(port3478.known,port3478.eligible)) unknown=\(port3478.eligible-port3478.known)")
for scope in [DomainScope.inbound, .dns, .local] { print("\(scope.rawValue)=\(stats.excluded[scope,default:0])") }
for transport in ["TCP","UDP"] {
    if let group = proxyProtocols[transport] {
        print("198.18/15 \(transport) eligible=\(ratio(group.known,group.eligible)) unknown=\(group.eligible-group.known)")
    }
    if let item = protocols[transport] { print("\(transport) eligible=\(ratio(item.known,item.eligible))") }
}
if replay { print("masked_direct_predictions=\(predictions) mismatches=\(mismatches)") }
if !replay, legacy == 0, let passed = stats.targetReached, let gap = stats.missingToExceed95 {
    print("eligible > 95%: \(passed) additional_needed=\(gap)")
} else { print("target not evaluated") }
