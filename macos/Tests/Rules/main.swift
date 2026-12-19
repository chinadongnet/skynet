import Foundation

var checks = 0
func check(_ value: Bool, _ message: String) {
    checks += 1
    if !value { fatalError("FAIL \(message)") }
}
func reject<T>(_ message: String, _ run: () throws -> T) {
    do { _ = try run(); check(false, message) } catch { check(true, message) }
}

// The child can only read a newly created test domain. Never access the app's live preferences.
if CommandLine.arguments.count == 4, CommandLine.arguments[1] == "--verify-restart" {
    guard let id = UUID(uuidString: CommandLine.arguments[2]),
          let defaults = UserDefaults(suiteName: "dev.skynet.test." + id.uuidString) else { exit(2) }
    let folder = FileManager.default.temporaryDirectory.appendingPathComponent(id.uuidString)
    let reopened = try RuleStore(directory: folder, defaults: defaults).load()
    let loaded = reopened.rules
    guard loaded.count == 2, loaded[0].id.uuidString == CommandLine.arguments[3],
          loaded[0].paused, !loaded[1].paused, loaded[1].allow,
          reopened.offline == .keepRules, !reopened.enabled else { exit(3) }
    exit(0)
}

let app = AppID(name: "Editor", key: "team:EXAMPLE:dev.test.editor")
let flow = Flow(app: app, transport: "TCP", direction: "出站", ip: "203.0.113.14",
                port: 443, domain: "api.example.com")
let allow = Rule(appKey: app.key, appName: app.name, allow: true)
let block = Rule(domain: "*.example.com", port: 443)
let rules = [block, allow]
let active = Policy(enabled: true, rules: rules)
func decision(_ rules: [Rule]) -> Outcome {
    Policy(enabled: true, rules: rules).decide(flow, online: true, pendingCount: 0)
}
check(decision(rules) == .block, "first matching rule")
let paused = try RuleChange.pause(block.id, true).applying(to: rules)
check(decision(paused) == .allow, "paused rule skipped")
check(Policy(enabled: true, rules: paused).resolution(flow, expired: false, answer: nil) == .allow, "pending re-evaluation")
check(try RuleChange.pause(block.id, false).applying(to: paused) == rules, "resume in place")
let down = try RuleChange.move(block.id, 1).applying(to: rules)
check(decision(down) == .allow, "reorder changes verdict")
check(try RuleChange.move(block.id, -1).applying(to: down) == rules, "move up")
reject("out of bounds") { try RuleChange.move(block.id, -1).applying(to: rules) }
reject("unknown ID") { try RuleChange.remove(UUID()).applying(to: rules) }
var edited = block
edited.port = 80
let changed = try RuleChange.edit(edited).applying(to: rules)
check(changed == [edited,allow] && decision(changed) == .allow, "edit retains position")
check(try RuleChange.remove(allow.id).applying(to: changed) == [edited], "remove by ID")
edited.domain = "*.a..b"
reject("invalid edit") { try RuleChange.edit(edited).applying(to: rules) }
reject("duplicate ID") { try RuleChange.insert(allow).applying(to: rules) }
reject("import race") { try RuleChange.replace(paused, expected: rules).applying(to: changed) }
check(try RuleChange.replace(paused, expected: rules).applying(to: rules) == paused, "confirmed replacement")
let full = (1...Policy.limit).map { Rule(port: $0) }
check(try RuleArchive.decode(RuleArchive.encode(full)) == full, "512 rules")
reject("over capacity") { try RuleChange.insert(block).applying(to: full) }
let fileData = try RuleArchive.encode(paused)
let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".json")
try fileData.write(to: file, options: .atomic)
defer { try? FileManager.default.removeItem(at: file) }
check(try RuleArchive.read(file) == paused, "export/import preserves order, IDs and paused")
let exported = String(decoding: fileData, as: UTF8.self)
check(!exported.contains("enabled") && !exported.contains("offline") && !exported.contains(flow.ip), "no session or flows")
reject("oversize") { try RuleArchive.decode(Data(count: RuleArchive.limit + 1)) }
reject("broken JSON") { try RuleArchive.decode(Data("{".utf8)) }
reject("unknown format") { try RuleArchive.decode(Data(#"{"version":2,"rules":[]}"#.utf8)) }
reject("no session injection") { try RuleArchive.decode(Data(#"{"version":1,"rules":[],"enabled":true}"#.utf8)) }
reject("unknown constraint") {
    try RuleArchive.decode(Data(exported.replacingOccurrences(of: "\"id\"", with: "\"extra\":true,\"id\"").utf8))
}
reject("invalid mixed import") { try RuleArchive.decode(JSONEncoder().encode(RuleArchive(version: 1, rules: [allow,edited]))) }
reject("duplicate import") { try RuleArchive.decode(JSONEncoder().encode(RuleArchive(version: 1, rules: [allow,allow]))) }
reject("empty rule") { try RuleArchive.encode([Rule()]) }
reject("invisible condition") { try RuleArchive.encode([Rule(appKey:"a\nb")]) }

let clock = ContinuousClock.now
check(OfflineRules(policy: active, owner: 501, now: clock) == nil, "default fail open")
var configured = Policy(enabled: false, rules: rules, offline: .keepRules)
check(OfflineRules(policy: configured, owner: 501, now: clock) == nil, "observe never blocks")
configured.enabled = true
let lease = OfflineRules(policy: configured, owner: 501, now: clock)!
check(lease.denies(flow, uid: 501, console: 501, now: clock.advanced(by: .seconds(59))), "explicit offline denial")
check(!lease.denies(flow, uid: 501, console: 501, now: clock.advanced(by: .seconds(60))), "expired")
check(!lease.denies(flow, uid: 502, console: 501, now: clock), "other user")
check(!lease.denies(flow, uid: 501, console: 502, now: clock), "console switched")
check(!lease.denies(flow, uid: 501, console: nil, now: clock), "no console")
var unknown = flow
unknown.domain = ""
unknown.domainHint = DomainHint(name: "api.example.com", origin: .dnsAnswer)
unknown.app.key = "different"
check(!lease.denies(unknown, uid: 501, console: 501, now: clock), "unmatched and inferred domain pass")
configured.rules = paused
check(!OfflineRules(policy: configured, owner: 501, now: clock)!.denies(flow, uid: 501, console: 501, now: clock), "offline pause")
check(!Request(policy: active, decisions: [:], refresh: true).acceptable(continuing: false), "cannot start enforcing")
check(!Request(policy: active, decisions: [:], refresh: false).acceptable(continuing: false), "expired session")
check(Request(policy: Policy(), decisions: [:], refresh: true).acceptable(continuing: false), "observe handshake")
check(Request(policy: active, decisions: [:], refresh: false).acceptable(continuing: true), "established session")

// Test interleaved flow IDs using the same policy and wire types as the extension.
let requests = (0..<128).map { i in Flow(app: app, transport: i % 2 == 0 ? "TCP" : "UDP", direction: "出站",
                                         ip: "192.0.2.1", port: 443) }
let ask = Policy(enabled: true)
let answers = Dictionary(uniqueKeysWithValues: requests.enumerated().map { ($0.element.id, $0.offset % 3 == 0) })
let wire = try JSONDecoder().decode(Request.self, from: JSONEncoder().encode(Request(policy: ask, decisions: answers, refresh: false)))
for (i, f) in requests.enumerated().reversed() {
    check(ask.decide(f, online: true, pendingCount: i) == .ask, "ask through capacity")
    check(wire.policy.resolution(f, expired: false, answer: wire.decisions[f.id]) == (i % 3 == 0 ? .allow : .block), "answer by UUID")
    check(wire.policy.resolution(f, expired: true, answer: wire.decisions[f.id]) == .timeout, "timeout wins")
    check(Policy.timeout(f) == (i % 2 == 0 ? 30 : 8), "deadline")
}
check(ask.decide(flow, online: true, pendingCount: 128) == .overload, "queue boundary")
check(ask.decide(flow, online: true, pendingCount: 0) == .ask, "one-time answer not retained")
check(decision(try RuleChange.insert(allow).applying(to: [])) == .allow, "remember allow")
var permanentDeny = allow
permanentDeny.allow = false
check(decision(try RuleChange.insert(permanentDeny).applying(to: [])) == .block, "remember deny")

let scope = TrialScope(id: UUID(), pid: getpid())
let isolated = Policy(enabled: true, rules: [Rule(port: 443)], trial: scope)
var testFlow = flow
testFlow.app.pid = getpid()
check(isolated.decide(testFlow, online: true, pendingCount: 0) == .monitor, "exclude other signature")
testFlow.app.key = "team:\(Config.team):\(Config.app)"
check(isolated.decide(testFlow, online: true, pendingCount: 0) == .block, "scope host")
testFlow.direction = "入站"
check(isolated.decide(testFlow, online: true, pendingCount: 0) == .monitor, "exclude inbound")
testFlow.direction = "出站"
testFlow.port = 53
check(isolated.decide(testFlow, online: true, pendingCount: 0) == .monitor, "exclude DNS")
testFlow.port = 443
testFlow.app.pid = getpid() + 1
check(isolated.decide(testFlow, online: true, pendingCount: 0) == .monitor, "exclude other process")
testFlow.trialID = scope.id
check(active.resolution(testFlow, expired: true, answer: false) == .monitor, "release old trial")
let suiteID = UUID().uuidString
let suite = "dev.skynet.test." + suiteID
let defaults = UserDefaults(suiteName: suite)!
defer { defaults.removePersistentDomain(forName: suite) }
let folder = FileManager.default.temporaryDirectory.appendingPathComponent(suiteID)
defer { try? FileManager.default.removeItem(at: folder) }
let store = RuleStore(directory: folder, defaults: defaults)
check(try store.load() == Policy(), "clean install")
var legacy = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rules)) as! [[String:Any]]
for i in legacy.indices { legacy[i]["paused"] = nil }
let old = try JSONSerialization.data(withJSONObject: legacy)
defaults.set(old, forKey: "skynet.rules.v1")
check(try store.load().rules == rules, "migrate previous format")
try store.save(Policy(enabled: true, rules: paused, offline: .keepRules))
reject("failed save does not overwrite") { try store.save(Policy(rules: [Rule()])) }
let reopened = try RuleStore(directory: folder, defaults: defaults).load()
check(reopened.rules == paused && reopened.offline == .keepRules && !reopened.enabled, "reopen in observe mode")
reject("disk failure reported") { try RuleStore(directory: store.file, defaults: defaults).save(Policy()) }
check(defaults.data(forKey: "skynet.rules.v1") == old, "legacy unchanged")
let reader = Process()
reader.executableURL = URL(fileURLWithPath: CommandLine.arguments[0])
reader.arguments = ["--verify-restart", suiteID, block.id.uuidString]
check(FileManager.default.fileExists(atPath: store.file.path), "file saved")
try reader.run()
reader.waitUntilExit()
check(reader.terminationStatus == 0, "reopen persisted rule order and paused state in a new process")
try Data("bad".utf8).write(to: store.file)
reject("no stale downgrade") { try store.load() }
print("PASS \(checks) rule checks, 128 interleaved decisions, migration, archive and offline policy")
