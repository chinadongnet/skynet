import Foundation

// Anonymous listener only. No contact with the installed system extension.
final class Probe: NSObject, NSXPCListenerDelegate, FilterChannel {
    private let queue = DispatchQueue(label: "dev.skynet.test.session")
    private var connected = false
    let ping = DispatchSemaphore(value: 0)
    func keepObservationAlive() { ping.signal() }
    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        connection.exportedInterface = NSXPCInterface(with: FilterChannel.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }
    func exchange(_ data: Data, reply: @escaping (Data) -> Void) {
        queue.async {
            guard let request = try? JSONDecoder().decode(Request.self, from: data),
                  request.acceptable(continuing: self.connected),
                  (try? RuleArchive.validate(request.policy.rules)) != nil else { reply(Data()); return }
            self.connected = true
            var flow = Flow(app: AppID(name: "Fixture"), transport: "TCP", direction: "出站", ip: "192.0.2.1", port: 443)
            flow.outcome = request.policy.decide(flow, online: true, pendingCount: 0)
            let batch = Batch(flows: [flow], lost: 0, enabled: request.policy.enabled,
                              snapshot: request.refresh, build: Config.build)
            reply((try? JSONEncoder().encode(batch)) ?? Data())
        }
    }
}
let probe = Probe()
let listener = NSXPCListener.anonymous()
listener.delegate = probe
listener.resume()
let client = NSXPCConnection(listenerEndpoint: listener.endpoint)
client.remoteObjectInterface = NSXPCInterface(with: FilterChannel.self)
client.resume()
let api = client.remoteObjectProxyWithErrorHandler { print($0); exit(2) } as! FilterChannel
let deny = Rule(port: 443)
let allow = Rule(port: 443, allow: true)
var paused = deny
paused.paused = true
let cases: [(Policy, Bool, Outcome?)] = [
    (Policy(enabled: true, rules: [deny]), false, nil),
    (Policy(), true, .monitor),
    (Policy(enabled: true, rules: [deny, allow]), false, .block),
    (Policy(enabled: true, rules: [paused, allow], offline: .keepRules), false, .allow),
    (Policy(enabled: true, rules: [allow, deny]), false, .allow),
    (Policy(enabled: true, rules: [paused]), false, .ask),
    (Policy(enabled: true, rules: [deny, deny]), false, nil),
    (Policy(), true, .monitor)
]
func verifyHeartbeat() {
    func allowed(_ policy: Policy = Policy(), connection: Bool = true,
                 user: Bool = true, online: Bool = true, age: Duration = .seconds(2)) -> Bool {
        ObservationLease.permits(policy: policy, sameConnection: connection, sameUser: user,
                                 online: online, sinceExchange: age)
    }
    precondition(allowed() && !allowed(Policy(enabled: true)))
    precondition(!allowed(Policy(trial: TrialScope(id: UUID(), pid: 42))))
    precondition(!allowed(connection: false) && !allowed(user: false) && !allowed(online: false))
    precondition(allowed(age: .seconds(14)) && !allowed(age: .seconds(15)))
    var heartbeat: ObservationHeartbeat? = ObservationHeartbeat { api.keepObservationAlive() }
    // Regular replies postpone the timer. The main queue then stalls for longer
    // than the extension's normal 3 second session timeout.
    for _ in 0..<3 {
        heartbeat?.acknowledged()
        precondition(probe.ping.wait(timeout: .now() + 0.45) == .timedOut)
    }
    heartbeat?.acknowledged()
    Thread.sleep(forTimeInterval: 3.6)
    for _ in 0..<3 { precondition(probe.ping.wait(timeout: .now()) == .success) }
    heartbeat = nil
    precondition(probe.ping.wait(timeout: .now() + 1) == .timedOut)
    print("PASS observation heartbeat during main queue stall, scope, expiry and cancellation")
    exit(0)
}
func exchange(_ i: Int) {
    guard i < cases.count else { print("PASS XPC: \(i) isolated policy exchanges"); DispatchQueue.main.async { verifyHeartbeat() }; return }
    let (policy, refresh, outcome) = cases[i]
    let data = try! JSONEncoder().encode(Request(policy: policy, decisions: [:], refresh: refresh))
    api.exchange(data) { result in
        if let outcome {
            guard let batch = try? JSONDecoder().decode(Batch.self, from: result),
                  batch.snapshot == refresh, batch.enabled == policy.enabled, batch.build == Config.build,
                  batch.flows.first?.outcome == outcome else { print("Unexpected verdict \(i)"); exit(1) }
        } else if !result.isEmpty { print("Expected rejection \(i)"); exit(1) }
        exchange(i + 1)
    }
}
exchange(0)
DispatchQueue.global().asyncAfter(deadline: .now() + 15) { exit(3) }
dispatchMain()
