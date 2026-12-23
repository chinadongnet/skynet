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
// v0.1.2: fixed denominator, no rule authority for correlated names.
check(decoded.build == nil && decoded.flows[0].domainSchema == nil, "old wire and storage")
check(Flow.hostname("API.Example.com.") == "api.example.com", "canonical FQDN")
for bad in ["", "foo", "*.example.com", "example.1", "a.b..", ".", "192.0.2.1", "::1", "a..b", "-a.b", "https://a.b"] {
    check(Flow.hostname(bad) == nil, "invalid name \(bad)")
}
var target = Flow(app: app, transport: "TCP", direction: "出站", ip: "198.18.0.1", port: 443)
target.domainSchema = 1
var sample = target
for ip in ["127.0.0.1", "10.0.0.1", "172.16.2.1", "192.168.0.1", "100.64.0.1", "169.254.1.2", "224.0.0.1", "255.255.255.255", "::1", "fe80::1", "fc00::1", "ff02::1", "::ffff:10.1.1.1"] {
    sample.ip = ip
    check(sample.domainScope == .local, "exclude \(ip)")
}
for ip in ["", "8.8.8.8", "198.19.255.255", "2001:4860:4860::8888", "::ffff:1.1.1.1", "64:ff9b::808:808"] {
    sample.ip = ip
    check(sample.domainScope == .eligible, "include \(ip)")
}
check(target.proxyRange && !sample.proxyRange, "synthetic address segment")
sample = target
sample.direction = "入站"
check(sample.domainScope == .inbound, "inbound")
sample.direction = "出站"
for port in [53,137,138,853,1900,5353,5355] {
    sample.port = port
    check(sample.domainScope == .dns, "discovery \(port)")
}
var names = DomainCache(limit: 1)
var directFlow = target
directFlow.domain = "API.example.com."
names.apply(&directFlow, now: 0)
var inferred = target
names.apply(&inferred, now: 1)
check(inferred.domainHint == DomainHint(name: "api.example.com", origin: .priorFlow), "same application IP")
check(inferred.title.hasPrefix("≈") && !Rule(domain: "api.example.com").matches(inferred), "hint has no policy authority")
try db.record([inferred])
check(try db.find("API.EXAMPLE").first == inferred, "hint search and persistence")
var isolated = target
isolated.app.key = "team:ABC:another"
names.apply(&isolated, now: 1)
check(isolated.domainHint == nil, "app isolation")
isolated.app = app
isolated.app.processOnly = true
names.apply(&isolated, now: 1)
check(isolated.domainHint == nil, "process-only not sufficient")
let dnsHint = DomainHint(name: "api.example.com", origin: .dnsAnswer)
let address = Prefix.address(target.ip)!
names.remember(app: app, address: address, hint: dnsHint, ttl: 30, now: 2)
var viaDNS = target
names.apply(&viaDNS, now: 3)
check(viaDNS.domainHint == dnsHint, "DNS provenance")
names.apply(&viaDNS, now: 32)
check(viaDNS.domainHint == inferred.domainHint, "expired DNS falls back to valid system observation")
check(!Rule(domain: dnsHint.name).matches(viaDNS), "fallback cannot authorize a domain rule")
names.apply(&directFlow, now: 33)
var conflict = target
conflict.domain = "another.example.com"
names.apply(&conflict, now: 34)
names.apply(&viaDNS, now: 35)
check(viaDNS.domainHint == nil, "ambiguous CDN")
names.remember(app: app, address: address, hint: dnsHint, ttl: 1000, now: 155)
names.apply(&viaDNS, now: 455)
check(viaDNS.domainHint == nil, "cap TTL")
// v0.2.5: same name, independent lifetimes. Inferences never seed the cache.
do {
    var cache = DomainCache(limit: 1)
    var probe = target
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 10, now: 0)
    cache.apply(&probe, now: 10)
    check(probe.domainHint == nil, "DNS-only evidence expires exactly at TTL")

    cache.remember(app: app, address: address, hint: dnsHint, ttl: 30, now: 10)
    cache.apply(&directFlow, now: 12)
    cache.apply(&probe, now: 13)
    check(probe.domainHint == dnsHint, "DNS still preferred after a system name")
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 1, now: 14)
    cache.apply(&probe, now: 15)
    check(probe.domainHint == inferred.domainHint, "reduced DNS TTL leaves the other clock intact")
    cache.apply(&probe, now: 131)
    check(probe.domainHint == inferred.domainHint, "independent prior flow survives DNS")
    cache.apply(&probe, now: 132)
    check(probe.domainHint == nil, "no TTL refresh from inference")

    cache.apply(&directFlow, now: 200)
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 200, now: 201)
    cache.apply(&probe, now: 320)
    check(probe.domainHint == dnsHint, "longer DNS survives expiry of system name")
    cache.apply(&probe, now: 401)
    check(probe.domainHint == nil, "expired prior flow does not reappear")
}
do {
    var cache = DomainCache(limit: 1)
    var probe = target
    cache.apply(&directFlow, now: 11)
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 5, now: 13)
    cache.reconcile(&probe, started: 10, now: 14)
    check(probe.domainHint == inferred.domainHint, "DNS outside window cannot mask timely system name")
    probe = target
    cache.reconcile(&probe, started: 12, now: 14)
    check(probe.domainHint == dnsHint, "DNS observation uses its own timestamp")
    probe = target
    cache.reconcile(&probe, started: 12, now: 18)
    check(probe.domainHint == nil, "expired DNS cannot lend its timestamp to earlier evidence")
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 5, now: 19)
    cache.reconcile(&probe, started: 12, now: 20)
    check(probe.domainHint == nil, "DNS after a gap starts a new window")
    cache.reconcile(&probe, started: 17, now: 20)
    check(probe.domainHint == dnsHint, "fresh DNS on the two-second boundary")
    cache.remember(app: app, address: address, hint: DomainHint(name: conflict.domain, origin: .dnsAnswer),
                   ttl: 1, now: 21)
    cache.reconcile(&probe, started: 17, now: 22)
    check(probe.domainHint == nil, "conflict revokes the hint through the longest lifetime")
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 5, now: 30)
    cache.apply(&probe, now: 31)
    check(probe.domainHint == nil, "matching DNS cannot clear a still-ambiguous address")
    var second = directFlow
    second.ip = "198.18.0.2"
    cache.apply(&second, now: 130)
    second.domain = ""
    cache.apply(&second, now: 130)
    check(second.domainHint == nil, "ambiguous key remains bounded and occupies one slot")
    second.domain = directFlow.domain
    cache.apply(&second, now: 131)
    second.domain = ""
    cache.apply(&second, now: 132)
    check(second.domainHint == inferred.domainHint, "last deadline releases the slot")
}

var metrics = DomainCounts()
metrics.add(snapshot[0])
check(metrics.total == 0 && metrics.targetReached == nil && DomainCounts.ratio(0,0) == "—", "empty snapshot")
sample.domain = "query.example.com"
sample.port = 53
metrics.add(sample)
metrics.add(target)
metrics.add(directFlow)
metrics.add(inferred)
check(metrics.total == 4 && metrics.original == 2 && metrics.covered == 3, "all incl DNS")
check(metrics.eligible == 3 && metrics.eligibleDirect == 1 && metrics.known == 2 && metrics.priorHints == 1, "eligible breakdown")
metrics = DomainCounts()
metrics.add(target)
for _ in 1...18 { metrics.add(directFlow) }
check(metrics.targetReached == false, "below 95")
metrics.add(directFlow)
check(metrics.targetReached == false && metrics.missingToExceed95 == 1, "exact 95 is not above")
metrics.add(directFlow)
check(metrics.targetReached == true && metrics.missingToExceed95 == 0, "above 95")
var boundary = DomainCounts()
boundary.eligible = 1521
boundary.known = 1382
check(boundary.missingToExceed95 == 63, "integer gap")
boundary.known += 63
check(boundary.targetReached == true, "above despite rounded 95.00")
check(Flow.endpointName("198.18.0.1", "api.example.com") == "api.example.com", "endpoint over placeholder")
check(Flow.endpointName("api.example.com", "other.example.com") == "api.example.com", "preserve direct name")
var lateCache = DomainCache()
var mapped = target
mapped.ip = "::ffff:198.18.0.1"
check(mapped.proxyRange, "mapped proxy")
lateCache.apply(&mapped, now: 10)
lateCache.remember(app: app, address: address, hint: dnsHint, ttl: 30, now: 11)
lateCache.reconcile(&mapped, started: 10, now: 18)
check(mapped.domainHint == dnsHint && mapped.domain.isEmpty, "late DNS on unchanged endpoint")
check(!Rule(domain: dnsHint.name).matches(mapped), "late hint never authorizes a rule")
var lateMiss = target
lateCache.reconcile(&lateMiss, started: 8, now: 18)
check(lateMiss.domainHint == nil, "late beyond two seconds")
lateCache.reconcile(&lateMiss, started: 10, now: 41)
check(lateMiss.domainHint == nil, "expired before report")
lateMiss.app.key = "team:other:app"
lateCache.reconcile(&lateMiss, started: 10, now: 18)
check(lateMiss.domainHint == nil, "late evidence isolated by app")
lateMiss = target
lateMiss.trialID = UUID()
lateCache.reconcile(&lateMiss, started: 10, now: 18)
check(lateMiss.domainHint == nil, "no late evidence for trial")
lateMiss = target
lateMiss.ip = "64:ff9b::c612:1"
lateCache.apply(&lateMiss, now: 18)
check(lateMiss.domainHint == nil, "NAT64 is not mapped IPv4")
lateCache.apply(&conflict, now: 19)
lateCache.reconcile(&mapped, started: 10, now: 20)
check(mapped.domainHint == nil, "withdraw conflicting hints across address forms")
lateCache = DomainCache()
lateCache.apply(&directFlow, now: 12)
lateCache.reconcile(&mapped, started: 10, now: 28)
check(mapped.domainHint?.origin == .priorFlow, "late system name on boundary")
lateCache = DomainCache()
lateMiss = target
lateCache.reconcile(&lateMiss, started: 10, now: 21)
check(lateMiss.domainHint == nil, "session reset")

// Reports may fill a missing endpoint long after the connection started.
do {
    var cache = DomainCache()
    var probe = target
    cache.remember(app: app, address: address, hint: dnsHint, ttl: 30, now: 13)
    cache.endpointChanged(&probe, previousIP: "", now: 16)
    cache.reconcile(&probe, started: 10, now: 16)
    check(probe.domainHint == nil, "late endpoint cannot restart the evidence window")
    cache.endpointChanged(&probe, previousIP: "", now: 16)
    cache.reconcile(&probe, started: 11, now: 16)
    check(probe.domainHint == dnsHint, "delayed endpoint accepts timely evidence")
    probe.port = 8443
    cache.endpointChanged(&probe, previousIP: target.ip, now: 17)
    check(probe.domainHint == dnsHint, "port-only update retains valid attribution")
    probe.ip = "::ffff:198.18.0.1"
    cache.endpointChanged(&probe, previousIP: target.ip, now: 17)
    check(probe.domainHint == dnsHint, "mapped alias retains the existing hint")
    probe.port = 53
    cache.endpointChanged(&probe, previousIP: target.ip, now: 18)
    check(probe.domainHint == nil, "service reclassification drops stale hint")
    probe = target
    cache.apply(&probe, now: 19)
    probe.ip = "198.18.0.2"
    cache.endpointChanged(&probe, previousIP: target.ip, now: 20)
    check(probe.domainHint == nil, "address change clears the previous hint")
    probe.domain = "late.example.com"
    let currentIP = probe.ip
    cache.endpointChanged(&probe, previousIP: currentIP, now: 21)
    var subsequent = probe
    subsequent.domain = ""
    cache.apply(&subsequent, now: 22)
    check(subsequent.domainHint == DomainHint(name: probe.domain, origin: .priorFlow),
          "late direct system name still seeds subsequent connections")
}

// The historical proxy and port counters can overlap. Each eligible miss gets one group.
do {
    var row = target
    row.port = 3478
    row.ip = "::ffff:198.19.1.1"
    check(DomainGap.classify(row) == .proxy, "proxy takes precedence over port")
    row.app.processOnly = true
    check(DomainGap.classify(row) == .identity, "untrusted relay cannot seed hints")
    row.ip = ""
    check(DomainGap.classify(row) == .endpoint, "missing address precedes missing key")
    row.ip = "8.8.8.8"
    row.app = AppID(name: "Example", path: "/Applications/Example", pid: 456)
    check(DomainGap.classify(row) == .port3478, "PID plus path is eligible for inference")
    row.app.pid = nil
    check(DomainGap.classify(row) == .identity, "path alone cannot identify the app")
    row.app = app
    row.port = 443
    check(DomainGap.classify(row) == .tcp, "ordinary TCP miss")
    row.transport = "UDP"
    check(DomainGap.classify(row) == .udp, "ordinary UDP miss")
    row.transport = "other"
    check(DomainGap.classify(row) == .other, "preserve unknown transport in denominator")
    row.trialID = UUID()
    check(DomainGap.classify(row) == nil, "exclude trials")
    row.trialID = nil
    row.port = 53
    let rows = [target, row, inferred, directFlow, snapshot[0]]
    var counts = DomainCounts()
    for item in rows { counts.add(item) }
    let gaps = rows.compactMap { DomainGap.classify($0) }
    check(gaps == [.proxy] && gaps.count == counts.eligible - counts.known, "unknown groups balance")
}

// A single IN question, a compressed owner, optional CNAME and AAAA.
let qname = "api.example.com"
let header: [UInt8] = [0,1,129,128,0,1,0,1,0,0,0,0]
let q: [UInt8] = [3,97,112,105,7,101,120,97,109,112,108,101,3,99,111,109,0]
let answerA: [UInt8] = [192,12,0,1,0,1,0,0,0,60,0,4,198,18,0,1]
let packet = header + q + [0,1,0,1] + answerA
func answers(_ bytes: [UInt8]) -> [DNSMetadata.Answer] { DNSMetadata.answers(Data(bytes), expected: qname) }
check(answers(packet).first?.address == address && answers(packet).first?.ttl == 60, "A record")
let answer6: [UInt8] = [192,12,0,28,0,1,0,0,2,88,0,16] + Prefix.address("2001:4860:4860::8888")!
let packet6 = header + q + [0,28,0,1] + answer6
check(answers(packet6).first?.address.count == 16 && answers(packet6).first?.ttl == 300, "AAAA capped")
let cname: [UInt8] = [192,12,0,5,0,1,0,0,0,9,0,4,1,120,192,16]
var chain = header + q + [0,1,0,1] + cname
chain[7] = 2
chain += [192,45] + Array(answerA.dropFirst(2))
check(answers(chain).first?.ttl == 9, "CNAME minimum TTL")
check(DNSMetadata.answers(Data(packet), expected: "unrelated.example").isEmpty, "wrong question")
for (index, value) in [(2,131),(2,1),(3,131),(5,2),(7,65),(12,255),(34,33),(42,0),(44,16)] {
    var malformed = packet
    malformed[index] = UInt8(value)
    check(answers(malformed).isEmpty, "reject invalid DNS \(index)")
}
check(answers(packet + [UInt8](repeating: 0, count: 4096)).isEmpty, "oversize")
check((0..<packet.count).allSatisfy { answers(Array(packet.prefix($0))).isEmpty }, "all truncated lengths")
var unrelated = packet
unrelated[34] = 16
check(answers(unrelated).isEmpty, "ignore unrelated owner")

var link = Recovery()
var hello = Batch(flows: [], lost: 0, enabled: false, snapshot: true, build: "3")
let oldCall = link.begin(now: 0)!
check(link.begin(now: 0) == nil && link.fail(oldCall, now: 1), "one outstanding call")
check(link.begin(now: 1.49) == nil, "backoff")
let newCall = link.begin(now: 1.5)!
check(!link.fail(oldCall, now: 2) && !link.accept(oldCall, batch: hello, expectedBuild: "3"), "late callbacks")
check(!link.accept(newCall, batch: hello, expectedBuild: "2"), "build mismatch")
hello.snapshot = false
check(!link.accept(newCall, batch: hello, expectedBuild: "3"), "no partial handshake")
hello.snapshot = true
hello.enabled = true
check(!link.accept(newCall, batch: hello, expectedBuild: "3"), "no online before observe")
hello.enabled = false
check(link.accept(newCall, batch: hello, expectedBuild: "3") && !link.needsSnapshot && link.failures == 0, "recovered")
for attempt in 1...10 {
    let id = link.begin(now: link.nextAttempt)!
    let now = link.nextAttempt
    check(link.fail(id, now: now) && link.needsSnapshot, "disconnect resets handshake")
    check(link.nextAttempt - now == [0.5,1,2,4][min(attempt-1,3)], "bounded backoff")
    check(link.shouldReload == [3,8].contains(attempt), "limited preference checks")
}
print("PASS \(checks) checks")
if CommandLine.arguments.contains("--live") {
    let sample = ObserverSmoke.run()
    check(sample.failure == nil && !sample.flows.isEmpty, "local lsof sample")
    print("PASS local sampling: \(sample.flows.count) flows, \(sample.flows.filter { !$0.app.key.isEmpty }.count) with verified identity")
}
enum ObserverSmoke {
    static func run() -> Snapshot { var observer = Observer(); return observer.sample() }
}
