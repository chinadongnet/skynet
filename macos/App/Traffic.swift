import Foundation

enum TrafficSource: String, CaseIterable {
    case network = "扩展连接", snapshots = "本地快照", trials = "隔离验收"
}
enum TrafficPeriod: String, CaseIterable {
    case hour = "最近一小时", today = "今天", day = "最近 24 小时", week = "最近 7 天", all = "全部保留记录", custom = "自定义"
}
enum TrafficGroup: String, CaseIterable {
    case app = "应用", domain = "域名", hour = "小时", day = "日期"
}
enum TrafficOrder: String, CaseIterable {
    case traffic = "总流量", received = "接收", sent = "发送", count = "连接数", denied = "拒绝数", newest = "最新"
}
enum NameSource: String, CaseIterable {
    case any = "全部来源", direct = "系统提供", dns = "DNS 推断", prior = "历史推断", missing = "无域名", query = "DNS 查询名"
}

// "closed == false" in retained history alone cannot prove a flow is live.
enum ByteReportState: String, CaseIterable {
    case waiting = "等待首报"
    case prolonged = "等待首报 ≥ 60 秒"
    case unknown = "未确认活动状态"
    case partial = "仅单向报告"
    case cumulative = "已有累计值"
    case final = "已有关闭报告"
    case incomplete = "关闭时报告不全"
    case excluded = "无需报告"

    static func classify(_ flow: Flow, asOf: Date, listed: Bool) -> Self {
        guard flow.direction != "未知", !flow.outcome.denied, flow.outcome != .ask else { return .excluded }
        if flow.received != nil && flow.sent != nil { return flow.closed ? .final : .cumulative }
        if flow.closed { return .incomplete }
        if flow.received != nil || flow.sent != nil { return .partial }
        guard listed else { return .unknown }
        return asOf.timeIntervalSince(flow.start) >= 60 ? .prolonged : .waiting
    }
}

struct TrafficKey: Hashable {
    let id: String
    let label: String
    let detail: String
    static func == (a: Self, b: Self) -> Bool { a.id == b.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

// Precompute expensive labels once for an immutable snapshot, including for repeated searches.
struct TrafficEntry {
    let flow: Flow
    let host: String
    let origin: NameSource
    let keywords: String
    let source: TrafficSource
    let scope: DomainScope
    init(_ flow: Flow) {
        self.flow = flow
        scope = flow.domainScope
        source = flow.trialID != nil ? .trials : flow.direction == "未知" ? .snapshots : .network
        if let name = flow.namedHost {
            host = name
            origin = flow.port == 53 ? .query : .direct
        } else if let hint = flow.domainHint {
            host = hint.name
            origin = hint.origin == .dnsAnswer ? .dns : .prior
        } else { host = ""; origin = .missing }
        keywords = (flow.search + " " + flow.app.key).lowercased()
    }
    func key(_ group: TrafficGroup, calendar: Calendar) -> TrafficKey {
        switch group {
        case .app:
            let a = flow.app
            let id = !a.key.isEmpty ? "key:" + a.key : !a.path.isEmpty ? "path:" + a.path : "name:" + a.name
            return TrafficKey(id: id, label: a.name, detail: !a.key.isEmpty ? a.key : a.path)
        case .domain:
            if host.isEmpty { return TrafficKey(id: "unknown", label: "无域名", detail: "没有可靠的域名证据") }
            if origin == .query { return TrafficKey(id: "dns:" + host, label: "查询 · " + host, detail: "DNS 查询名") }
            return TrafficKey(id: "host:" + host, label: host, detail: "含已标记的推断结果")
        case .hour, .day:
            let instant = calendar.dateInterval(of: group == .hour ? .hour : .day, for: flow.start)?.start ?? flow.start
            let dc = calendar.dateComponents([.year,.month,.day,.hour], from: instant)
            var label = String(format: "%04d-%02d-%02d", dc.year!, dc.month!, dc.day!)
            if group == .hour { label += String(format: " %02d:00", dc.hour!) }
            return TrafficKey(id: String(instant.timeIntervalSince1970), label: label,
                              detail: calendar.timeZone.abbreviation(for: instant) ?? calendar.timeZone.identifier)
        }
    }
}

struct TrafficQuery: Equatable {
    var term = "", application = "", domain = "", port = "", transport = "", direction = "", outcome = ""
    var source = TrafficSource.network
    var period = TrafficPeriod.all
    var origin = NameSource.any
    var byteState: ByteReportState?
    var group = TrafficGroup.app
    var order = TrafficOrder.traffic
    var lower = Calendar.current.dateInterval(of: .minute, for: Date())!.start.addingTimeInterval(-3600)
    var upper = Calendar.current.dateInterval(of: .minute, for: Date())!.end
    var focus: TrafficKey?

    var validation: String? {
        if !port.isEmpty && !(1...65535).contains(Int(port) ?? 0) { return "请输入 1 至 65535 之间的端口。" }
        if period == .custom && lower >= upper { return "起始时间必须早于结束时间。" }
        return nil
    }
    func window(now: Date, calendar: Calendar) -> (Date, Date) {
        switch period {
        case .all: return (.distantPast, .distantFuture)
        case .today: return (calendar.startOfDay(for: now), now)
        case .hour: return (now.addingTimeInterval(-3600), now)
        case .day: return (now.addingTimeInterval(-86400), now)
        case .week: return (now.addingTimeInterval(-604800), now)
        case .custom: return (lower, upper)
        }
    }
}

struct TrafficTotal: Identifiable {
    var id: String { key.id }
    let key: TrafficKey
    var count = 0, denied = 0, receivedReports = 0, sentReports = 0, inferred = 0
    var received: UInt128 = 0, sent: UInt128 = 0
    var latest = Date.distantPast
    var volume: UInt128 { received + sent }
    private(set) var reports = [ByteReportState: Int]()
    mutating func add(_ item: TrafficEntry, state: ByteReportState) {
        reports[state, default: 0] += 1
        let f = item.flow
        count += 1
        if f.outcome.denied { denied += 1 }
        if item.origin == .dns || item.origin == .prior { inferred += 1 }
        if let n = f.received { received += UInt128(n); receivedReports += 1 }
        if let n = f.sent { sent += UInt128(n); sentReports += 1 }
        latest = max(latest, f.start)
    }
    func value(_ order: TrafficOrder) -> UInt128 {
        switch order {
        case .traffic: return volume
        case .received: return received
        case .sent: return sent
        case .count: return UInt128(count)
        case .denied: return UInt128(denied)
        case .newest: return 0
        }
    }
}

// Keep the immutable dataset shared with the worker. Filtering stores one Int
// per match and preserves the order used for paging and export.
struct TrafficMatches: RandomAccessCollection {
    private let snapshot: [TrafficEntry]
    private var positions = [Int]()
    init(_ snapshot: [TrafficEntry] = []) { self.snapshot = snapshot }
    var startIndex: Int { positions.startIndex }
    var endIndex: Int { positions.endIndex }
    subscript(index: Int) -> TrafficEntry { snapshot[positions[index]] }
    fileprivate mutating func include(_ index: Int) { positions.append(index) }
}

struct TrafficReport {
    private(set) var entries = TrafficMatches()
    var groups = [TrafficTotal]()
    var domains = DomainCounts()
    var total = TrafficTotal(key: TrafficKey(id: "all", label: "合计", detail: ""))
    var asOf = Date()
    var retained = 0
    var maxVolume: UInt128 = 0
    var query = TrafficQuery()
    private var activeStarts = [UUID: Date]()
    func byteState(_ flow: Flow) -> ByteReportState {
        .classify(flow, asOf: asOf, listed: activeStarts[flow.id] == flow.start)
    }
    init() {}
    init(_ snapshot: [TrafficEntry], query q: TrafficQuery, now: Date, calendar: Calendar = .current,
         activeStarts: [UUID: Date] = [:]) {
        self.activeStarts = activeStarts
        query = q
        asOf = now
        retained = snapshot.count
        guard q.validation == nil else { return }
        let (start, end) = q.window(now: now, calendar: calendar)
        let text = q.term.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let port = Int(q.port)
        var map = [String: TrafficTotal]()
        entries = TrafficMatches(snapshot)
        for (index, item) in snapshot.enumerated() {
            let f = item.flow
            guard item.source == q.source, f.start >= start, f.start < end,
                  port == nil || f.port == port,
                  q.transport.isEmpty || q.transport == f.transport,
                  q.direction.isEmpty || q.direction == f.direction,
                  q.outcome.isEmpty || q.outcome == f.outcome.rawValue,
                  q.origin == .any || q.origin == item.origin,
                  text.isEmpty || item.keywords.contains(text),
                  q.domain.isEmpty || item.host.localizedCaseInsensitiveContains(q.domain),
                  q.application.isEmpty || f.app.name.localizedCaseInsensitiveContains(q.application) ||
                    f.app.key.localizedCaseInsensitiveContains(q.application) else { continue }
            let state = byteState(f)
            guard q.byteState == nil || q.byteState == state else { continue }
            let key = item.key(q.group, calendar: calendar)
            guard q.focus == nil || q.focus == key else { continue }
            map[key.id, default: TrafficTotal(key: key)].add(item, state: state)
            entries.include(index)
            total.add(item, state: state)
            if item.source == .network {
                domains.add(f, scope: item.scope, hasDirect: item.origin == .direct || item.origin == .query)
            }
        }
        maxVolume = map.values.lazy.map(\.volume).max() ?? 0
        groups = map.values.sorted {
            let a = $0.value(q.order), b = $1.value(q.order)
            if a != b { return a > b }
            if q.order == .newest && $0.latest != $1.latest { return $0.latest > $1.latest }
            return $0.id < $1.id
        }
    }

    static let groupPageSize = 12
    var groupPages: Int { max(1, (groups.count + Self.groupPageSize - 1) / Self.groupPageSize) }
    func groupPage(_ index: Int) -> [TrafficTotal] {
        guard index >= 0, index < groupPages else { return [] }
        return Array(groups.dropFirst(index * Self.groupPageSize).prefix(Self.groupPageSize))
    }

    static let pageSize = 100
    var pages: Int { max(1, (entries.count + Self.pageSize - 1) / Self.pageSize) }
    func page(_ index: Int) -> [Flow] {
        guard index >= 0, index < pages else { return [] }
        return entries.dropFirst(index * Self.pageSize).prefix(Self.pageSize).map(\.flow)
    }

    private static func quote(_ field: String) -> String {
        let first = field.trimmingCharacters(in: .whitespacesAndNewlines).first
        let protect = first.map { "=+-@＝＋－＠".contains($0) } ?? false
        return "\"" + (protect ? "'" : "") + field.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }

    func csv(summary: Bool) -> Data {
        var output = "\u{FEFF}"
        func row(_ values: [String]) {
            output += values.map(Self.quote).joined(separator: ",") + "\r\n"
        }
        let clock = ISO8601DateFormatter()
        clock.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if summary {
            row([query.group.rawValue, "标识或时区", "连接数", "拒绝数", "推断数", "接收字节", "发送字节", "接收有报告", "发送有报告", "最近开始 UTC"] + ByteReportState.allCases.map(\.rawValue))
            for g in groups {
                row([g.key.label, g.key.detail, String(g.count), String(g.denied), String(g.inferred),
                     g.receivedReports == 0 ? "" : String(g.received), g.sentReports == 0 ? "" : String(g.sent),
                     String(g.receivedReports), String(g.sentReports), clock.string(from: g.latest)]
                    + ByteReportState.allCases.map { String(g.reports[$0, default: 0]) })
            }
        } else {
            row(["连接 ID", "开始 UTC", "应用", "签名标识", "方向", "协议", "IP", "端口", "域名", "域名来源", "判定", "接收字节", "发送字节", "记录来源", "收发报告状态"])
            for item in entries {
                let f = item.flow
                row([f.id.uuidString, clock.string(from: f.start), f.app.name, f.app.key, f.direction, f.transport,
                     f.ip, String(f.port), item.host, item.origin.rawValue, f.outcome.rawValue,
                     f.received.map(String.init) ?? "", f.sent.map(String.init) ?? "", item.source.rawValue, byteState(f).rawValue])
            }
        }
        return Data(output.utf8)
    }
}
