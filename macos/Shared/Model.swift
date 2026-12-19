import Foundation
import Darwin

struct AppID: Codable, Equatable {
    var name: String
    var path = ""
    var signature = "未验证"
    var key = ""   // Verified team + identifier, or a verified code directory hash.
    // Optional for legacy history and mixed-version XPC.
    var pid: Int32?
    var source: String?
    var issue: String?
    var relay: String?
    var bundleID: String?
    var processOnly: Bool?

    var identified: Bool {
        guard processOnly != true, name != Identity.unknown, !name.isEmpty else { return false }
        return !path.isEmpty || source == "signingID" || source == nil
    }

    mutating func setPath(_ value: String, source: String) {
        guard value.hasPrefix("/"), value != "/" else { return }
        path = value
        name = URL(fileURLWithPath: value).lastPathComponent
        self.source = source
    }

    var details: String {
        let label: String?
        switch source {
        case "tokenPath": label = "扩展进程路径"
        case "hostPath": label = "宿主进程路径"
        case "signingID": label = "签名标识"
        case "executable": label = "可执行文件"
        default: label = nil
        }
        let scope = processOnly == true ? "仅建连进程，来源应用未确认" : nil
        return [scope, pid.map { "PID \($0)" }, label, bundleID, signature, issue, relay.map { "代发进程 \($0)" }]
            .compactMap { $0 }.joined(separator: " · ")
    }
}

enum Outcome: String, Codable, CaseIterable {
    case monitor = "观察", allow = "允许", block = "拒绝", ask = "待决定"
    case timeout = "超时拒绝", offline = "离线放行", overload = "繁忙放行"
    var denied: Bool { self == .block || self == .timeout }
}

struct Flow: Codable, Identifiable, Equatable {
    var id = UUID()
    var start = Date()
    var app: AppID
    var transport: String
    var direction = "未知"
    var ip: String
    var port: Int
    var domain = ""
    var outcome: Outcome = .monitor
    var deadline: Date?
    var received: UInt64?
    var sent: UInt64?
    var closed = false
    var domainHint: DomainHint?
    var domainSchema: Int?
    var trialID: UUID?
    // Compare the whole record so zero counters, metadata and terminal events
    // remain distinct. Never suppress a close that may outlive its active row.
    func needsDelivery(after previous: Flow?) -> Bool {
        closed || self != previous
    }

    var endpoint: String {
        let host = ip.isEmpty ? "地址未知" : ip.contains(":") ? "[\(ip)]" : ip
        return port > 0 ? "\(host):\(port)" : host
    }
    var title: String {
        if let direct = namedHost { return (port == 53 ? "查询 " : "") + "\(direct):\(port)" }
        if let hint = domainHint { return "≈ \(hint.name):\(port)" }
        return domain.isEmpty ? endpoint : "\(domain):\(port)"
    }
    var search: String {
        [app.name, app.path, app.details, transport, direction, endpoint, domain, domainHint?.name ?? "", outcome.rawValue].joined(separator: " ")
    }
}

struct Prefix {
    private let bytes: [UInt8]
    private let bits: Int
    static func address(_ text: String) -> [UInt8]? {
        guard !text.contains("\0") else { return nil }
        for (family, size) in [(AF_INET, 4), (AF_INET6, 16)] {
            var buffer = [UInt8](repeating: 0, count: size)
            if inet_pton(family, text, &buffer) == 1 { return buffer }
        }
        return nil
    }
    init?(_ text: String) {
        let parts = text.components(separatedBy: "/")
        guard parts.count <= 2, let address = Self.address(parts[0]) else { return nil }
        let width = address.count * 8
        let mask = parts.count == 2 ? Int(parts[1]) : width
        guard let mask, (0...width).contains(mask) else { return nil }
        bytes = address
        bits = mask
    }
    func contains(_ ip: String) -> Bool {
        guard let other = Self.address(ip), other.count == bytes.count else { return false }
        let whole = bits / 8, rest = bits % 8
        guard other.prefix(whole) == bytes.prefix(whole) else { return false }
        return rest == 0 || bytes[whole] >> (8-rest) == other[whole] >> (8-rest)
    }
}

struct Rule: Codable, Identifiable, Equatable {
    var id = UUID()
    var appKey = ""
    var appName = ""
    var network = ""
    var domain = ""
    var port: Int?
    var transport = ""
    var direction = ""
    var allow = false
    var paused = false
    static func host(_ value: String) -> String {
        let s = value.lowercased()
        return s.hasSuffix(".") ? String(s.dropLast()) : s
    }
    var valid: Bool {
        guard appKey.utf8.count <= 512, appName.utf8.count <= 512, network.utf8.count <= 64,
              domain.utf8.count <= 256,
              [appKey, appName, network, domain].allSatisfy({ $0.rangeOfCharacter(from: .controlCharacters) == nil }),
              (!appKey.isEmpty || !network.isEmpty || !domain.isEmpty || port != nil),
              ["", "TCP", "UDP"].contains(transport),
              ["", "入站", "出站"].contains(direction),
              network.isEmpty || Prefix(network) != nil,
              port.map({ (1...65535).contains($0) }) ?? true else { return false }
        if domain.isEmpty { return true }
        let name = Self.host(domain.hasPrefix("*.") ? String(domain.dropFirst(2)) : domain)
        return Self.validHost(name)
    }
    static func validHost(_ name: String) -> Bool {
        return name.utf8.count <= 253 && name.components(separatedBy: ".").allSatisfy {
            !$0.isEmpty && $0.utf8.count <= 63 && $0.first != "-" && $0.last != "-" &&
            $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") }
        }
    }
    func matches(_ flow: Flow) -> Bool {
        guard !paused, appKey.isEmpty || appKey == flow.app.key,
              transport.isEmpty || transport == flow.transport,
              direction.isEmpty || direction == flow.direction,
              port == nil || port == flow.port,
              network.isEmpty || Prefix(network)?.contains(flow.ip) == true, valid else { return false }
        guard !domain.isEmpty else { return true }
        let pattern = Self.host(domain), name = Self.host(flow.domain)
        return pattern.hasPrefix("*.") ? name.hasSuffix(String(pattern.dropFirst())) : name == pattern
    }
    var summary: String {
        [appKey.isEmpty ? "所有应用" : (appName.isEmpty ? appKey : appName), direction, transport, network, domain,
         port.map { "端口 \($0)" } ?? ""].filter { !$0.isEmpty }.joined(separator: "  ·  ")
    }
}

// Only the authenticated host can exercise its own outbound 443 flows.
// The endpoint is fixed in the development app. No other app is filtered in this mode.
struct TrialScope: Codable, Equatable {
    let id: UUID
    let pid: Int32
    func includes(_ flow: Flow) -> Bool {
        flow.app.pid == pid && flow.direction == "出站" && flow.port == 443 &&
        flow.app.key == "team:\(Config.team):\(Config.app)" && ["TCP", "UDP"].contains(flow.transport)
    }
}

struct Policy: Codable, Equatable {
    var enabled = false
    var rules: [Rule] = []
    var offline: OfflineMode = .allow
    var trial: TrialScope?
    static let limit = 512
    func decide(_ flow: Flow, online: Bool, pendingCount: Int) -> Outcome {
        guard online else { return .offline }
        guard enabled, ["TCP", "UDP"].contains(flow.transport) else { return .monitor }
        if let trial, !trial.includes(flow) { return .monitor }
        if let rule = rules.first(where: { $0.matches(flow) }) { return rule.allow ? .allow : .block }
        return pendingCount < 128 ? .ask : .overload
    }
    func resolution(_ flow: Flow, expired: Bool, answer: Bool?) -> Outcome? {
        if !enabled || trial?.id != flow.trialID { return .monitor }
        if expired { return .timeout }
        if let answer { return answer ? .allow : .block }
        guard let rule = rules.first(where: { $0.matches(flow) }) else { return nil }
        return rule.allow ? .allow : .block
    }
    static func timeout(_ flow: Flow) -> TimeInterval { flow.transport == "UDP" ? 8 : 30 }
}

struct Request: Codable {
    var policy: Policy
    var decisions: [UUID: Bool]
    var refresh: Bool
    func acceptable(continuing: Bool) -> Bool {
        refresh ? (!policy.enabled && decisions.isEmpty) : continuing
    }
}
// A full refresh can replay active flows, but not a terminal report once
// its flow has been removed from the provider's active dictionary.
struct FlowChanges {
    static let capacity = 4096
    static let terminalReserve = 512
    private(set) var rows = [UUID: Flow]()

    mutating func publish(_ flow: Flow) -> Bool {
        if rows.count >= Self.capacity, rows[flow.id] == nil, flow.outcome != .ask {
            guard flow.closed, !flow.outcome.denied,
                  flow.received != nil, flow.sent != nil,
                  rows.count < Self.capacity + Self.terminalReserve else { return false }
        }
        rows[flow.id] = flow
        return true
    }

    mutating func clear() { rows.removeAll(keepingCapacity: true) }

    mutating func includeSnapshot(_ active: [UUID: Flow]) {
        for (id, flow) in active { rows[id] = flow }
    }
}

struct Batch: Codable {
    var flows: [Flow]
    var lost: Int
    var enabled: Bool
    var snapshot: Bool
    // Only sent to the authenticated host. Never a field of a persisted Flow.
    var unresolved: [UUID: Data]?
    var build: String?
    var trialID: UUID?
}
@objc(SkynetFilterChannel) protocol FilterChannel {
    func keepObservationAlive()
    func exchange(_ data: Data, reply: @escaping (Data) -> Void)
}
enum Config {
    static let app = Bundle.main.infoDictionary?["SkynetBaseID"] as? String ?? "dev.skynet.firewall"
    static let ext = app + ".filter"
    static var team: String { Bundle.main.infoDictionary?["SkynetTeam"] as? String ?? "" }
    static var build: String { Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "local" }
    static var service: String { "\(team).\(app).ipc.b\(build)" }
    static func requirement(_ id: String) -> String {
        "anchor apple generic and identifier \"\(id)\" and certificate leaf[subject.OU] = \"\(team)\""
    }
}
