import Foundation

enum RuleProblem: LocalizedError {
    case invalid, duplicate, capacity, missing, file, size, stale
    var errorDescription: String? {
        switch self {
        case .invalid: return "条件无效。请检查身份、IP、域名和端口。"
        case .duplicate: return "存在重复的规则 ID。"
        case .capacity: return "最多保存 \(Policy.limit) 条规则。"
        case .missing: return "规则已不存在，请重新选择。"
        case .file: return "无法读取规则。请选择 Skynet 导出的版本 1 JSON 文件。"
        case .size: return "规则文件过大，请使用不超过 1 MiB 的文件。"
        case .stale: return "预览期间本地规则发生变化，请重新导入。"
        }
    }
}

// Only rules can be transferred. Neither enforcement nor disconnect settings travel with them.
struct RuleArchive: Codable {
    let version: Int
    let rules: [Rule]
    static let limit = 1_048_576

    static func validate(_ rules: [Rule]) throws {
        guard rules.count <= Policy.limit else { throw RuleProblem.capacity }
        guard Set(rules.map(\.id)).count == rules.count else { throw RuleProblem.duplicate }
        guard rules.allSatisfy(\.valid) else { throw RuleProblem.invalid }
    }
    static func encode(_ rules: [Rule]) throws -> Data {
        try validate(rules)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .prettyPrinted, .withoutEscapingSlashes]
        let data = try encoder.encode(RuleArchive(version: 1, rules: rules))
        guard data.count <= limit else { throw RuleProblem.size }
        return data
    }
    static func decode(_ data: Data) throws -> [Rule] {
        guard data.count <= limit else { throw RuleProblem.size }
        // Unknown constraints must never silently turn into wider rules.
        let fields: Set<String> = ["id","appKey","appName","network","domain","port","direction","transport","allow","paused"]
        guard let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(root.keys) == ["version","rules"], let items = root["rules"] as? [[String: Any]],
              items.allSatisfy({ Set($0.keys).isSubset(of: fields) }),
              let archive = try? JSONDecoder().decode(Self.self, from: data),
              archive.version == 1 else { throw RuleProblem.file }
        try validate(archive.rules)
        return archive.rules
    }

    static func read(_ url: URL) throws -> [Rule] {
        guard try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true else { throw RuleProblem.file }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        return try decode(file.read(upToCount: limit + 1) ?? Data())
    }
}

enum RuleChange {
    case insert(Rule), edit(Rule), pause(UUID, Bool), move(UUID, Int), remove(UUID)
    case replace([Rule], expected: [Rule])

    func applying(to current: [Rule]) throws -> [Rule] {
        var rules = current
        func index(_ id: UUID) throws -> Int {
            guard let i = current.firstIndex(where: { $0.id == id }) else { throw RuleProblem.missing }
            return i
        }
        switch self {
        case .insert(let rule): rules.insert(rule, at: 0)
        case .edit(let rule): rules[try index(rule.id)] = rule
        case .pause(let id, let value): rules[try index(id)].paused = value
        case .move(let id, let offset):
            let i = try index(id)
            guard [-1,1].contains(offset), rules.indices.contains(i + offset) else { throw RuleProblem.invalid }
            rules.swapAt(i, i + offset)
        case .remove(let id): rules.remove(at: try index(id))
        case .replace(let replacement, let expected):
            guard current == expected else { throw RuleProblem.stale }
            rules = replacement
        }
        try RuleArchive.validate(rules)
        return rules
    }
}

// A completed write precedes publishing a policy. The old defaults are read only
// on first migration; a corrupt new file must not resurrect superseded rules.
struct RuleStore {
    let directory: URL
    let defaults: UserDefaults
    var file: URL { directory.appendingPathComponent("rules-v2.json") }
    private let legacy = "skynet.rules.v1"

    func load() throws -> Policy {
        let data: Data
        do { data = try Data(contentsOf: file) }
        catch CocoaError.fileReadNoSuchFile { return try migrate() }
        guard data.count <= RuleArchive.limit + 1024,
              var root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let option = root.removeValue(forKey: "offline") as? String,
              let mode = OfflineMode(rawValue: option) else { throw RuleProblem.file }
        let rules = try RuleArchive.decode(JSONSerialization.data(withJSONObject: root, options: [.withoutEscapingSlashes]))
        return Policy(rules: rules, offline: mode)
    }

    private func migrate() throws -> Policy {
        guard let old = defaults.data(forKey: legacy) else { return Policy() }
        guard var items = try JSONSerialization.jsonObject(with: old) as? [[String: Any]] else { throw RuleProblem.file }
        for i in items.indices where items[i]["paused"] == nil { items[i]["paused"] = false }
        let rules = try RuleArchive.decode(JSONSerialization.data(withJSONObject: ["version": 1, "rules": items]))
        let policy = Policy(rules: rules)
        try save(policy)
        return policy
    }

    func save(_ policy: Policy) throws {
        let archive = try RuleArchive.encode(policy.rules)
        guard var root = try JSONSerialization.jsonObject(with: archive) as? [String: Any] else { throw RuleProblem.file }
        root["offline"] = policy.offline.rawValue
        let data = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys, .withoutEscapingSlashes])
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        try data.write(to: file, options: .atomic)
    }
}

enum OfflineMode: String, Codable {
    case allow, keepRules
}

// Only a currently enforcing, authenticated session can leave a short-lived rule set.
// ContinuousClock includes sleep time. No prompts, new history or DNS capture while offline.
struct OfflineRules {
    let owner: uid_t
    let expires: ContinuousClock.Instant
    private let rules: [Rule]

    init?(policy: Policy, owner: uid_t, now: ContinuousClock.Instant) {
        guard policy.enabled, policy.trial == nil, policy.offline == .keepRules, !policy.rules.isEmpty else { return nil }
        self.owner = owner
        expires = now.advanced(by: .seconds(60))
        rules = policy.rules
    }
    func denies(_ flow: Flow, uid: uid_t, console: uid_t?, now: ContinuousClock.Instant) -> Bool {
        guard uid == owner, console == owner, now < expires,
              ["TCP","UDP"].contains(flow.transport),
              let rule = rules.first(where: { $0.matches(flow) }) else { return false }
        return !rule.allow
    }
}
