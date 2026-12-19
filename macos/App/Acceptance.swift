import Foundation
import Network

// A short, explicit on-device check. Never changes the user's saved rules.
// Positive TCP controls must reach .ready. A network error alone never counts as a denial.
final class Acceptance {
    enum Step: String, CaseIterable {
        case onceAllow = "TCP 本次允许", onceDeny = "TCP 本次拒绝"
        case ruleAllow = "TCP 规则允许", ruleDeny = "TCP 规则拒绝"
        case udpDeny = "UDP 规则拒绝", deadlines = "TCP 与 UDP 并发超时"
        case recovery = "TCP 再次允许"

        var rule: Bool? {
            switch self {
            case .ruleAllow: return true
            case .ruleDeny, .udpDeny: return false
            default: return nil
            }
        }
        var answer: Bool? {
            switch self {
            case .onceAllow, .recovery: return true
            case .onceDeny: return false
            default: return nil
            }
        }
        var transports: [String] {
            if self == .deadlines { return ["TCP", "UDP"] }
            return self == .udpDeny ? ["UDP"] : ["TCP"]
        }
        var expected: Outcome {
            if self == .deadlines { return .timeout }
            return (rule ?? answer) == true ? .allow : .block
        }
    }
    private(set) var scope = TrialScope(id: UUID(), pid: getpid())
    private var index = 0
    private var step: Step { Step.allCases[index] }
    private var started: Date?
    private let limit = ContinuousClock.now.advanced(by: .seconds(110))
    private var connections: [NWConnection] = []
    private var ready = Set<String>()
    private var pending = Set<UUID>()
    private var confirmed = Set<String>()
    private var log: [String] = []
    private(set) var finished = false
    var status: String {
        if finished { return log.joined(separator: " · ") }
        return "\(index + 1)/\(Step.allCases.count) \(step.rawValue) · 已核实 \(confirmed.sorted().joined(separator: " "))"
    }
    var policy: Policy {
        let key = "team:\(Config.team):\(Config.app)"
        let rules = step.rule.map { [Rule(appKey: key, appName: "Skynet", port: 443, direction: "出站", allow: $0)] } ?? []
        return Policy(enabled: true, rules: rules, trial: scope)
    }
    private func start() {
        started = Date()
        let token = scope.id
        for proto in step.transports {
            // A TCP handshake or a standard HTTP/3 QUIC handshake only, no HTTP request.
            let parameters: NWParameters = proto == "TCP" ? .tcp : .quic(alpn: ["h3"])
            let connection = NWConnection(host: "chatgpt.com", port: 443, using: parameters)
            connection.stateUpdateHandler = { [weak self] state in
                guard let self, token == self.scope.id, !self.finished else { return }
                if case .ready = state { self.ready.insert(proto) }
            }
            connections.append(connection)
            connection.start(queue: .main)
        }
    }
    private func cancelConnections() {
        for c in connections { c.stateUpdateHandler = nil; c.cancel() }
        connections.removeAll()
    }
    func stop(_ reason: String) {
        cancelConnections()
        finished = true
        log.append(reason)
    }
    func process(_ batch: Batch, answers: inout [UUID: Bool]) {
        guard !finished else { return }
        if ContinuousClock.now >= limit { stop("验收超时"); return }
        guard batch.trialID == scope.id else { return }
        guard let started else { start(); return }
        if step.expected.denied && !ready.isEmpty { stop("\(step.rawValue) 未拦截"); return }
        for flow in batch.flows where flow.trialID == scope.id && step.transports.contains(flow.transport) {
            if flow.outcome == .ask {
                pending.insert(flow.id)
                if let answer = step.answer { answers[flow.id] = answer }
                continue
            }
            guard flow.outcome == step.expected else {
                stop("\(step.rawValue) 意外结果 \(flow.outcome.rawValue)"); return
            }
            if step.rule == nil && !pending.contains(flow.id) { continue }
            if step == .deadlines && Date().timeIntervalSince(flow.start) < Policy.timeout(flow) - 0.25 {
                stop("提前超时"); return
            }
            confirmed.insert(flow.transport)
        }
        let elapsed = Date().timeIntervalSince(started)
        let complete = Set(step.transports).isSubset(of: confirmed)
        if complete && (step.expected == .allow ? ready.contains("TCP") : elapsed >= 2) {
            log.append("✓ " + step.rawValue)
            cancelConnections()
            if index + 1 == Step.allCases.count { stop("全部通过"); return }
            index += 1
            scope = TrialScope(id: UUID(), pid: getpid())
            self.started = nil
            ready.removeAll()
            pending.removeAll()
            confirmed.removeAll()
        } else if elapsed > (step == .deadlines ? 40 : 12) {
            stop("\(step.rawValue) 未通过，扩展确认 \(confirmed.sorted())，握手成功 \(ready.sorted())")
        }
    }
    deinit { cancelConnections() }
}
