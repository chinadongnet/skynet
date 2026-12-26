import Foundation
import Darwin

// The denominator is independent of whether a hostname was found.
enum DomainScope: String, CaseIterable {
    case eligible = "可归属"
    case inbound = "入站"
    case dns = "DNS / 发现服务"
    case local = "本地 / 特殊地址"
    case snapshot = "本地快照"

    static func classify(_ f: Flow) -> Self {
        guard f.direction != "未知" else { return .snapshot }
        guard f.direction == "出站" else { return .inbound }
        if [53, 137, 138, 853, 1900, 5353, 5355].contains(f.port) { return .dns }
        // A missing endpoint remains a miss. 198.18/15 is included for local DNS proxies.
        guard let bytes = Prefix.address(f.ip) else { return .eligible }
        return routable(bytes) ? .eligible : .local
    }

    static func routable(_ b: [UInt8]) -> Bool {
        if b.count == 16 {
            if b.prefix(10).allSatisfy({ $0 == 0 }) && b[10] == 255 && b[11] == 255 {
                return routable(Array(b.suffix(4)))
            }
            if b.starts(with: [0x00,0x64,0xff,0x9b] + [UInt8](repeating: 0, count: 8)) {
                return routable(Array(b.suffix(4)))
            }
            return b[0] & 0xe0 == 0x20 && !b.starts(with: [0x20,0x01,0x0d,0xb8])
        }
        guard b.count == 4 else { return false }
        switch (b[0], b[1], b[2]) {
        case (0,_,_), (10,_,_), (100,64...127,_), (127,_,_), (169,254,_),
             (172,16...31,_), (192,168,_), (192,0,0), (192,0,2), (198,51,100),
             (203,0,113), (224...255,_,_): return false
        default: return true
        }
    }
}

enum DomainOrigin: String, Codable {
    case priorFlow, dnsAnswer
    var label: String { self == .dnsAnswer ? "DNS 应答推断" : "同应用历史推断" }
}

struct DomainHint: Codable, Equatable {
    let name: String
    let origin: DomainOrigin
}

extension Flow {
    static func hostname(_ value: String?) -> String? {
        guard let value, !value.isEmpty, value.utf8.count <= 254 else { return nil }
        let name = Rule.host(value)
        guard !name.hasSuffix("."), !name.contains("*"), name.contains("."),
              name.split(separator: ".").last?.contains(where: { $0.isLetter }) == true,
              Rule.validHost(name) else { return nil }
        return name
    }

    static func endpointName(_ existing: String, _ candidate: String) -> String {
        hostname(existing) == nil && hostname(candidate) != nil ? candidate : existing
    }

    var namedHost: String? { Self.hostname(domain) }
    var domainScope: DomainScope { DomainScope.classify(self) }
    var proxyRange: Bool {
        guard let raw = Prefix.address(ip) else { return false }
        let bytes = DomainCache.canonical(raw)
        guard bytes.count == 4 else { return false }
        return bytes[0] == 198 && (bytes[1] == 18 || bytes[1] == 19)
    }
    var domainNote: String {
        if let direct = namedHost {
            return (port == 53 ? "DNS 查询名 · " : "系统提供 · ") + direct
        }
        if let hint = domainHint { return "\(hint.origin.label) · \(hint.name) · 不参与规则" }
        return domainScope == .eligible ? "暂无可靠域名" : domainScope.rawValue
    }
}

struct DomainCounts {
    var total = 0, original = 0, direct = 0, eligible = 0, known = 0, eligibleDirect = 0
    var dnsHints = 0, priorHints = 0
    var excluded: [DomainScope: Int] = [:]
    mutating func add(_ f: Flow) {
        add(f, scope: f.domainScope, hasDirect: f.namedHost != nil)
    }
    mutating func add(_ f: Flow, scope: DomainScope, hasDirect: Bool) {
        guard scope != .snapshot else { return }
        total += 1
        if !f.domain.isEmpty { original += 1 }
        if hasDirect { direct += 1 }
        guard scope == .eligible else { excluded[scope, default: 0] += 1; return }
        eligible += 1
        if hasDirect { eligibleDirect += 1; known += 1 }
        else if let hint = f.domainHint {
            known += 1
            if hint.origin == .dnsAnswer { dnsHints += 1 } else { priorHints += 1 }
        }
    }
    var covered: Int { direct + dnsHints + priorHints }
    static func ratio(_ n: Int, _ d: Int) -> String {
        d == 0 ? "—" : String(format: "%d/%d (%.2f%%)", n, d, 100 * Double(n) / Double(d))
    }
    var missingToExceed95: Int? {
        eligible > 0 ? max(0, eligible * 95 / 100 + 1 - known) : nil
    }
    var targetReached: Bool? { missingToExceed95.map { $0 == 0 } }
}

// Queue-confined. Only direct OS names and matched DNS answers seed this cache.
// Conflicting bindings suppress inference until the ambiguity window expires.
struct DomainCache {
    private struct Key: Hashable {
        let app: String
        let address: [UInt8]
    }
    private struct Evidence {
        let observed: TimeInterval
        let expires: TimeInterval

        func usable(at now: TimeInterval, started: TimeInterval?) -> Bool {
            guard observed <= now, now < expires else { return false }
            guard let started else { return true }
            return observed >= started && observed <= started + 2
        }
    }

    // Keep both clocks under one key. A conflict retains only the deadline.
    private struct Binding {
        let name: String?
        let expires: TimeInterval
        var dns: Evidence?
        var prior: Evidence?

        func hint(at now: TimeInterval, started: TimeInterval? = nil) -> DomainHint? {
            guard let name else { return nil }
            if let dns, dns.usable(at: now, started: started) {
                return DomainHint(name: name, origin: .dnsAnswer)
            }
            if let prior, prior.usable(at: now, started: started) {
                return DomainHint(name: name, origin: .priorFlow)
            }
            return nil
        }
    }
    private var entries = [Key: Binding]()
    private let limit: Int
    init(limit: Int = 4096) { self.limit = limit }
    // Only IPv4-mapped IPv6 is an alias. Keep NAT64 and native IPv6 separate.
    static func canonical(_ bytes: [UInt8]) -> [UInt8] {
        if bytes.count == 16, bytes[10] == 255, bytes[11] == 255,
           bytes.prefix(10).allSatisfy({ $0 == 0 }) { return Array(bytes.suffix(4)) }
        return bytes
    }

    static func applicationKey(_ app: AppID) -> String? {
        guard app.processOnly != true else { return nil }
        if !app.key.isEmpty { return app.key }
        guard let pid = app.pid, pid > 0, !app.path.isEmpty else { return nil }
        return "process:\(pid):\(app.path)"
    }

    private func key(_ app: AppID, _ raw: [UInt8]) -> Key? {
        guard let identity = Self.applicationKey(app) else { return nil }
        return Key(app: identity, address: Self.canonical(raw))
    }

    mutating func remember(app: AppID, address: [UInt8], hint: DomainHint,
                           ttl: TimeInterval, now: TimeInterval) {
        guard ttl > 0, Flow.hostname(hint.name) == hint.name, DomainScope.routable(address), let key = key(app, address) else { return }
        let expiry = now + min(ttl, 300)
        let existing = entries[key]
        if let active = existing, active.expires > now, active.name != hint.name {
            entries[key] = Binding(name: nil, expires: max(active.expires, expiry))
            return
        }

        // Only an uninterrupted observation from the same source keeps its start.
        // A fresh DNS answer may reduce its own TTL without changing prior flows.
        var dns = existing?.dns.flatMap { $0.expires > now ? $0 : nil }
        var prior = existing?.prior.flatMap { $0.expires > now ? $0 : nil }
        switch hint.origin {
        case .dnsAnswer:
            dns = Evidence(observed: dns?.observed ?? now, expires: expiry)
        case .priorFlow:
            prior = Evidence(observed: prior?.observed ?? now, expires: expiry)
        }
        let item = Binding(name: hint.name, expires: max(dns?.expires ?? now, prior?.expires ?? now),
                           dns: dns, prior: prior)
        if entries.count >= limit && existing == nil {
            entries = entries.filter { $0.value.expires > now }
            guard entries.count < limit else { return }
        }
        entries[key] = item
    }

    // An address learned from a later report is not a new connection. Only a
    // direct name can seed the cache here. Let reconcile check the original clock.
    mutating func endpointChanged(_ flow: inout Flow, previousIP: String, now: TimeInterval) {
        if flow.namedHost != nil {
            apply(&flow, now: now)
        } else if flow.domainHint != nil {
            guard flow.domainScope == .eligible,
                  let previous = Prefix.address(previousIP), let current = Prefix.address(flow.ip),
                  Self.canonical(previous) == Self.canonical(current) else {
                flow.domainHint = nil
                return
            }
        }
    }

    // A report may arrive much later. Bound the evidence time, not the report time.
    // Reuse only a unique, still-live answer for this app and address.
    func reconcile(_ flow: inout Flow, started: TimeInterval, now: TimeInterval) {
        guard flow.trialID == nil, flow.namedHost == nil, flow.domainScope == .eligible,
              let address = Prefix.address(flow.ip), let key = key(flow.app, address),
              let item = entries[key], item.expires > now else { return }
        if let previous = flow.domainHint {
            if previous.name != item.name { flow.domainHint = nil }
            return
        }
        flow.domainHint = item.hint(at: now, started: started)
    }

    mutating func apply(_ flow: inout Flow, now: TimeInterval) {
        flow.domainHint = nil
        guard flow.trialID == nil, flow.domainScope == .eligible, let address = Prefix.address(flow.ip),
              let key = key(flow.app, address) else { return }
        if let name = flow.namedHost {
            remember(app: flow.app, address: address, hint: DomainHint(name: name, origin: .priorFlow),
                     ttl: 120, now: now)
        } else if let item = entries[key], item.expires > now {
            flow.domainHint = item.hint(at: now)
        }
    }
}

// Disjoint observations from the retained row, not guesses about why a name is missing.
// This breakdown runs only in the offline report, outside the live table's refresh path.
enum DomainGap: String, CaseIterable {
    case endpoint = "no_address"
    case identity = "no_app_key"
    case proxy = "proxy_range"
    case port3478 = "port_3478"
    case tcp = "other_tcp"
    case udp = "other_udp"
    case other = "other_transport"

    static func classify(_ flow: Flow) -> Self? {
        guard flow.trialID == nil, flow.domainScope == .eligible,
              flow.namedHost == nil, flow.domainHint == nil else { return nil }
        guard Prefix.address(flow.ip) != nil else { return .endpoint }
        guard DomainCache.applicationKey(flow.app) != nil else { return .identity }
        if flow.proxyRange { return .proxy }
        if flow.port == 3478 { return .port3478 }
        switch flow.transport {
        case "TCP": return .tcp
        case "UDP": return .udp
        default: return .other
        }
    }
}

// Only the first response on a named, outbound UDP/53 flow is considered.
// No network requests, packet logging or raw reply data in XPC or storage.
enum DNSMetadata {
    struct Answer {
        let address: [UInt8]
        let ttl: UInt32
    }

    static func answers(_ data: Data, expected: String) -> [Answer] {
        guard (12...4096).contains(data.count), let expected = Flow.hostname(expected) else { return [] }
        let b = Array(data)
        func u16(_ offset: Int) -> Int { Int(b[offset]) << 8 | Int(b[offset + 1]) }
        // Successful, non-truncated standard response, exactly one IN question.
        guard u16(2) & 0xfa0f == 0x8000, u16(4) == 1, (1...64).contains(u16(6)) else { return [] }
        func name(_ cursor: inout Int) -> String? {
            var labels = [String](), pos = cursor, jumped = false, length = 0, jumps = 0
            while pos < b.count {
                let size = Int(b[pos])
                if size == 0 {
                    if !jumped { cursor = pos + 1 }
                    return Flow.hostname(labels.joined(separator: "."))
                }
                if size >= 192 {
                    guard pos + 1 < b.count, jumps < 12 else { return nil }
                    let target = u16(pos) & 0x3fff
                    guard target >= 12, target < pos else { return nil }
                    if !jumped { cursor = pos + 2 }
                    pos = target
                    jumped = true
                    jumps += 1
                    continue
                }
                length += size + 1
                guard size <= 63, length <= 254, pos + size < b.count else { return nil }
                let bytes = b[(pos + 1)...(pos + size)]
                guard !bytes.contains(46), let label = String(bytes: bytes, encoding: .ascii) else { return nil }
                labels.append(label)
                pos += size + 1
            }
            return nil
        }
        var i = 12
        guard name(&i) == expected, i + 4 <= b.count, u16(i + 2) == 1 else { return [] }
        let questionType = u16(i)
        guard questionType == 1 || questionType == 28 else { return [] }
        i += 4
        var aliases = [String: (String, UInt32)](), records = [String: [Answer]]()
        for _ in 0..<u16(6) {
            guard let owner = name(&i), i + 10 <= b.count, u16(i + 2) == 1 else { return [] }
            let kind = u16(i), ttl = UInt32(u16(i + 4)) << 16 | UInt32(u16(i + 6))
            let size = u16(i + 8)
            i += 10
            let end = i + size
            guard end <= b.count else { return [] }
            if kind == 5 {
                guard let target = name(&i), i == end, aliases[owner] == nil else { return [] }
                aliases[owner] = (target, ttl)
            } else if kind == questionType && size == (kind == 1 ? 4 : 16) {
                records[owner, default: []].append(Answer(address: Array(b[i..<end]), ttl: ttl))
            }
            i = end
        }
        var owner = expected, expiry: UInt32 = 300
        for _ in 0...8 {
            if let (target, ttl) = aliases[owner] {
                guard records[owner] == nil else { return [] }
                owner = target
                expiry = min(expiry, ttl)
            } else {
                return (records[owner] ?? []).compactMap {
                    let ttl = min(expiry, $0.ttl)
                    return ttl == 0 ? nil : Answer(address: $0.address, ttl: ttl)
                }
            }
        }
        return []
    }
}
