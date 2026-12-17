import Foundation
var checks = 0
func check(_ pass: Bool, _ label: String) {
    checks += 1
    if !pass { fatalError("FAIL: \(label)") }
}

let app = AppID(name: "Example", path: "/Applications/Example", signature: "Team", key: "team:ABC:example")
var flow = Flow(app: app, transport: "TCP", direction: "出站", ip: "192.0.2.38", port: 443, domain: "Api.Example.Com.")
let match = Rule(appKey: app.key, network: "192.0.2.0/24", domain: "*.example.com", port: 443,
                 transport: "TCP", direction: "出站", allow: true)
check(match.matches(flow), "conjunctive rule")
check(!Rule().valid, "empty global rule")
check(!Rule(network: "192.0.2.0/33").valid, "bad CIDR")
check(!Rule(network: "192.0.2.0/").valid, "empty mask")
check(!Rule(domain: "*example.com").valid, "wildcard boundary")
check(!Rule(domain: "example..com").valid, "malformed domain")
check(!Rule(port: 0).valid && !Rule(port: 65536).valid, "invalid ports")
check(!Rule(appKey: "another").matches(flow), "signing identity")
check(!Rule(port: 443, direction: "入站").matches(flow), "direction")
check(!Rule(port: 443, transport: "UDP").matches(flow), "protocol")
check(Rule(network: "192.0.2.38").matches(flow), "exact IPv4")
check(Prefix("2001:db8::/33")?.contains("2001:db8:1234::4") == true, "v6 prefix")
check(Prefix("2001:db8::/33")?.contains("2001:db8:8000::4") == false, "v6 boundary")
check(Prefix("::/0")?.contains(flow.ip) == false, "family separation")
check(Prefix("0.0.0.0/0")?.contains(flow.ip) == true, "all v4")
for domain in ["example.com", "badexample.com", "api.example.com.other", ""] {
    var other = flow
    other.domain = domain
    check(!match.matches(other), "domain boundary \(domain)")
}
var policy = Policy(enabled: false, rules: [match])
check(policy.decide(flow, online: true, pendingCount: 0) == .monitor, "default monitor")
policy.enabled = true
check(policy.decide(flow, online: false, pendingCount: 0) == .offline, "offline")
check(policy.decide(flow, online: true, pendingCount: 0) == .allow, "allow")
policy.rules.insert(Rule(port: 443), at: 0)
check(policy.decide(flow, online: true, pendingCount: 0) == .block, "precedence")
check(policy.resolution(flow, expired: false, answer: nil) == .block, "pending updated")
policy.rules = []
check(policy.decide(flow, online: true, pendingCount: 0) == .ask, "unknown")
check(policy.decide(flow, online: true, pendingCount: 128) == .overload, "queue limit")
check(policy.resolution(flow, expired: true, answer: true) == .timeout, "late answer")
check(policy.resolution(flow, expired: false, answer: true) == .allow, "allow once")
check(policy.resolution(flow, expired: false, answer: false) == .block, "block once")
check(policy.resolution(flow, expired: false, answer: nil) == nil, "still waiting")
check(Policy().resolution(flow, expired: false, answer: nil) == .monitor, "switch mode")
check(Policy.timeout(flow) == 30, "TCP timeout")
flow.transport = "UDP"
check(Policy.timeout(flow) == 8, "UDP timeout")
let batch = Batch(flows: [flow], lost: 1, enabled: true, snapshot: false)
let decoded = try JSONDecoder().decode(Batch.self, from: JSONEncoder().encode(batch))
check(decoded.flows == [flow] && decoded.lost == 1, "batch IPC")
let req = Request(policy: Policy(enabled: true, rules: [match]), decisions: [flow.id: true], refresh: true)
let roundtrip = try JSONDecoder().decode(Request.self, from: JSONEncoder().encode(req))
check(roundtrip.policy == req.policy && roundtrip.decisions == req.decisions, "policy IPC")
var observer = Observer()
let fixture = """
p813
cExample
f7
PTCP
n127.0.0.1:8080
TST=LISTEN
f8
PTCP
n192.0.2.1:1200->192.0.2.9:443
TST=ESTABLISHED
f9
PUDP
n[fe80::7%en0]:333->[fe80::9%en0]:53
f10
PTCP
n192.0.2.1:2111->192.0.2.9:443
TST=CLOSE_WAIT
"""
let snapshot = observer.parse(fixture) { _, _ in app }
check(snapshot.count == 2, "exclude listeners and inactive sockets")
check(snapshot.contains { $0.ip == "fe80::9" && $0.port == 53 }, "scoped IPv6")
check(Set(snapshot.map(\.id)) == Set(observer.parse(fixture) { _, _ in app }.map(\.id)), "snapshot dedup")
check(observer.parse("") { _, _ in app }.isEmpty, "closed socket disappears")
let db = try History(":memory:")
try db.record(snapshot + [flow])
flow.sent = 1234
try db.record([flow])
check(try db.find("EXAMPLE").count == 3, "history upsert")
check(try db.find("api.example").first?.sent == 1234, "bytes updated")
check(try db.find("' OR 1=1--").isEmpty, "bound search")
try db.clear()
check(try db.find("").isEmpty, "history clear")
let own = Identity.resolve(pid: getpid())
check(!own.key.isEmpty && !own.path.isEmpty, "verify running test binary")
check(Identity.resolve(pid: -1).key.isEmpty, "invalid process cannot create persistent identity")
// The old SQLite JSON has no diagnostics or XPC audit hints.
let legacy = try JSONDecoder().decode(AppID.self, from: Data(#"{"name":"Example","path":"","signature":"未验证","key":""}"#.utf8))
check(legacy.pid == nil && legacy.source == nil && legacy.details == "未验证", "legacy app history")
check(decoded.unresolved == nil, "legacy batch without hints")
var token = audit_token_t()
let words = MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size
var count = mach_msg_type_number_t(words)
let status = withUnsafeMutablePointer(to: &token) { pointer in
    pointer.withMemoryRebound(to: integer_t.self, capacity: words) {
        task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
    }
}
check(status == KERN_SUCCESS, "current audit token")
let audit = withUnsafeBytes(of: token) { Data($0) }
let pathResult = Identity.executable(audit)
check(try pathResult.get() == own.path, "kernel resolves token to current executable")
check(Identity.resolve(pid: -1, token: audit).key == own.key, "token takes priority over PID")
let invalid = Identity.resolve(pid: getpid(), token: Data([0]))
check(invalid.key.isEmpty && invalid.source == "unknown" && invalid.issue != nil, "no PID fallback for invalid token")
check(Identity.describe(POSIXError(.ESRCH)) != Identity.describe(POSIXError(.EPERM)), "diagnostic distinction")
let failed = AppID(name: Identity.unknown, pid: getpid(), source: "unknown", issue: "路径查询失败", relay: "代理进程")
let cache = IdentityCache()
check(cache.resolve(audit, now: 0) { failed } == failed, "first miss")
check(cache.resolve(audit, now: 0.9) { own } == failed, "bound negative lookup rate")
check(cache.resolve(audit, now: 1) { own } == own, "new flow retries")
check(cache.resolve(audit, now: 2) { failed } == own, "positive cache")
check(cache.resolve(Data([1]), now: 2) { failed } == failed, "cache separated by token")
check(cache.resolve(audit, now: 61) { failed } == failed, "positive cache expires")
var unassigned = flow
unassigned.app = failed
let host = HostAttribution()
let hints = Batch(flows: [unassigned], lost: 0, enabled: false, snapshot: true, unresolved: [unassigned.id: audit])
var retry = try JSONDecoder().decode(Batch.self, from: JSONEncoder().encode(hints))
host.enrich(&retry) { _ in .failure(POSIXError(.EPERM)) }
check(retry.flows[0].app == failed && retry.unresolved == nil, "no relay promotion or hint retention")
retry = hints
host.enrich(&retry)
let enriched = retry.flows[0]
check(enriched.app.path == own.path && enriched.app.source == "hostPath", "host retries same token")
check(enriched.app.key.isEmpty && !Rule(appKey: own.key).matches(enriched), "host path is not a rule identity")
check(enriched.app.relay == failed.relay && enriched.outcome == unassigned.outcome, "keep relay and outcome")
check(!String(decoding: try JSONEncoder().encode(enriched), as: UTF8.self).contains(audit.base64EncodedString()), "no token in history")
var closed = hints
closed.flows[0].closed = true
host.enrich(&closed) { _ in .failure(POSIXError(.ESRCH)) }
check(closed.flows[0].app == enriched.app, "cached attribution survives process exit")
var trusted = hints
trusted.flows[0].app = own
host.enrich(&trusted)
check(trusted.flows[0].app == own, "host cannot override verified identity")
try db.record([enriched])
check(try db.find("代理进程").first?.app == enriched.app, "diagnostics persisted and searchable")
var processOnly = enriched.app
processOnly.processOnly = true
check(!processOnly.identified && enriched.app.identified && !failed.identified, "exclude process-only and relay")
var wrongToken = hints
wrongToken.unresolved = [unassigned.id: Data([0])]
host.enrich(&wrongToken) { _ in fatalError("unexpected lookup") }
check(wrongToken.flows[0].app == failed, "ignore malformed host hint")
var wrongID = hints
wrongID.unresolved = [UUID(): audit]
host.enrich(&wrongID)
check(wrongID.flows[0].app == failed, "do not mix up flow IDs")
print("PASS \(checks) checks")
if CommandLine.arguments.contains("--live") {
    let sample = ObserverSmoke.run()
    check(sample.failure == nil && !sample.flows.isEmpty, "local lsof sample")
    print("PASS local sampling: \(sample.flows.count) flows, \(sample.flows.filter { !$0.app.key.isEmpty }.count) with verified identity")
}
enum ObserverSmoke {
    static func run() -> Snapshot { var observer = Observer(); return observer.sample() }
}
