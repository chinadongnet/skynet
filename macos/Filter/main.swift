import Foundation
import NetworkExtension
import Network
import SystemConfiguration

private struct Pending {
    var socket: NEFilterSocketFlow
    var expiry: TimeInterval
}

// All mutable state lives on one queue. Never wait for an XPC reply on this queue.
@objc(SkynetFilter)
final class SkynetFilter: NEFilterDataProvider, NSXPCListenerDelegate, FilterChannel {
    private let state = DispatchQueue(label: "dev.skynet.filter")
    private var listener: NSXPCListener?
    private var clock: DispatchSourceTimer?
    private var policy = Policy()
    private var lastContact: TimeInterval = -100
    private var owner: uid_t?
    private var pending = [UUID: Pending]()
    private var active = [UUID: Flow]()
    private var changes = [UUID: Flow]()
    private var lost = 0
    private var desynced = false
    private let identities = IdentityCache()
    private var unresolved = [UUID: Data]()
    private var uptime: TimeInterval { ProcessInfo.processInfo.systemUptime }
    private var online: Bool { owner != nil && uptime - lastContact < 3 }

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        state.sync {
            let server = NSXPCListener(machServiceName: Config.service)
            server.setConnectionCodeSigningRequirement(Config.requirement(Config.app))
            server.delegate = self
            listener = server
            server.resume()
            let timer = DispatchSource.makeTimerSource(queue: state)
            timer.schedule(deadline: .now() + .milliseconds(200), repeating: .milliseconds(200))
            timer.setEventHandler { [weak self] in self?.sweep() }
            clock = timer
            timer.resume()
        }
        apply(NEFilterSettings(rules: [], defaultAction: .filterData), completionHandler: completionHandler)
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        state.sync {
            reset()
            clock?.cancel()
            listener?.invalidate()
        }
        completionHandler()
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        guard connection.effectiveUserIdentifier >= 500 else { return false }
        connection.exportedInterface = NSXPCInterface(with: FilterChannel.self)
        connection.exportedObject = self
        connection.resume()
        return true
    }

    func exchange(_ data: Data, reply: @escaping (Data) -> Void) {
        var uid: uid_t = 0
        guard let client = NSXPCConnection.current(),
              SCDynamicStoreCopyConsoleUser(nil, &uid, nil) != nil,
              uid == client.effectiveUserIdentifier, data.count <= 2_000_000,
              let req = try? JSONDecoder().decode(Request.self, from: data),
              req.policy.rules.count <= Policy.limit, req.policy.rules.allSatisfy(\.valid)
        else { reply(Data()); return }
        let batch = state.sync { () -> Batch in
            if owner != uid || !online { reset() }
            owner = uid
            lastContact = uptime
            policy = req.policy
            sweep(answers: req.decisions)
            let full = req.refresh || desynced
            if full {
                for flow in active.values { changes[flow.id] = flow }
                desynced = false
            }
            var batch = Batch(flows: Array(changes.values), lost: lost, enabled: policy.enabled, snapshot: full)
            if !unresolved.isEmpty {
                batch.unresolved = unresolved.filter { changes[$0.key] != nil }
                unresolved = unresolved.filter { active[$0.key] != nil }
            }
            changes.removeAll(keepingCapacity: true)
            lost = 0
            return batch
        }
        reply((try? JSONEncoder().encode(batch)) ?? Data())
    }

    private func reset() {
        for id in Array(pending.keys) { finish(id, .offline) }
        owner = nil
        policy = Policy()
        changes.removeAll()
        active.removeAll()
        unresolved.removeAll()
        lost = 0
    }

    private func sweep(answers: [UUID: Bool] = [:]) {
        if !online { if owner != nil { reset() }; return }
        for id in Array(pending.keys) {
            guard let item = pending[id], let flow = active[id] else { continue }
            if let action = policy.resolution(flow, expired: uptime >= item.expiry, answer: answers[id]) {
                finish(id, action)
            }
        }
    }

    private func publish(_ flow: Flow) {
        if changes.count >= 4096 && changes[flow.id] == nil && flow.outcome != .ask {
            lost += 1
            desynced = true
            return
        }
        changes[flow.id] = flow
    }

    private func verdict(_ result: Outcome) -> NEFilterNewFlowVerdict {
        if result.denied { return .drop() }
        let allow = NEFilterNewFlowVerdict.allow()
        allow.shouldReport = true
        allow.statisticsReportFrequency = .medium
        return allow
    }

    private func finish(_ id: UUID, _ result: Outcome) {
        guard let item = pending.removeValue(forKey: id), var flow = active[id] else { return }
        flow.outcome = result
        flow.deadline = nil
        flow.closed = result.denied
        active[id] = flow.closed ? nil : flow
        publish(flow)
        resumeFlow(item.socket, with: verdict(result))
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow,
              let data = flow.sourceAppAuditToken ?? flow.sourceProcessAuditToken,
              data.count == MemoryLayout<audit_token_t>.size else { return .allow() }
        let token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        let uid = audit_token_to_euid(token)
        guard state.sync(execute: { online && owner == uid }) else { return .allow() }
        let proto = socket.socketProtocol == IPPROTO_TCP ? "TCP" : socket.socketProtocol == IPPROTO_UDP ? "UDP" : ""
        guard !proto.isEmpty else { return .allow() }
        var ip = "", port = 0, domain = socket.remoteHostname ?? ""
        if case let .hostPort(host, p) = socket.remoteFlowEndpoint {
            port = Int(p.rawValue)
            switch host {
            case .ipv4(let address): ip = "\(address)"
            case .ipv6(let address): ip = String("\(address)".prefix { $0 != "%" })
            case .name(let name, _): if domain.isEmpty { domain = name }
            @unknown default: break
            }
        }
        var app = identities.resolve(data, now: uptime) {
            Identity.resolve(pid: audit_token_to_pid(token), token: data)
        }
        if flow.sourceAppAuditToken == nil { app.processOnly = true }
        // DNS and other delegated sockets may have a separate creator.
        // Never substitute that identity for the originating application.
        if let creator = flow.sourceProcessAuditToken, creator != data,
           creator.count == MemoryLayout<audit_token_t>.size {
            let process = creator.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
            let euid = audit_token_to_euid(process)
            if euid == uid {
                let relay = identities.resolve(creator, now: uptime) {
                    Identity.resolve(pid: audit_token_to_pid(process), token: creator)
                }
                app.relay = "\(relay.name) (PID \(audit_token_to_pid(process)))"
            } else {
                app.relay = "其他用户或系统服务"
            }
        }
        var record = Flow(id: flow.identifier, app: app, transport: proto,
                          direction: flow.direction == .inbound ? "入站" : "出站",
                          ip: ip, port: port, domain: domain)
        return state.sync {
            guard online && uid == owner else { return .allow() }
            let outcome = policy.decide(record, online: true, pendingCount: pending.count)
            if active.count >= 8192 && !outcome.denied {
                lost += 1
                return .allow()
            }
            if outcome == .ask {
                let delay = Policy.timeout(record)
                pending[record.id] = Pending(socket: socket, expiry: uptime + delay)
                record.deadline = Date().addingTimeInterval(delay)
            }
            record.outcome = outcome
            record.closed = outcome.denied
            if !record.closed { active[record.id] = record }
            publish(record)
            if app.source == "unknown", changes[record.id] != nil || !record.closed {
                unresolved[record.id] = data
            }
            return outcome == .ask ? .pause() : verdict(outcome)
        }
    }

    override func handle(_ report: NEFilterReport) {
        guard let id = report.flow?.identifier,
              report.event == .flowClosed || report.event == .statistics else { return }
        state.async {
            guard var record = self.active[id] else { return }
            record.received = UInt64(report.bytesInboundCount)
            record.sent = UInt64(report.bytesOutboundCount)
            record.closed = report.event == .flowClosed
            if record.closed { self.pending[id] = nil }
            self.active[id] = record.closed ? nil : record
            self.publish(record)
        }
    }
}

autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
