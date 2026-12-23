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
    private var lastContact = ContinuousClock.now
    private var lastExchange = ContinuousClock.now
    private weak var observationClient: NSXPCConnection?
    private var fallback: OfflineRules?
    private var consoleUser: uid_t? {
        var uid: uid_t = 0
        return SCDynamicStoreCopyConsoleUser(nil, &uid, nil) == nil ? nil : uid
    }
    private var owner: uid_t?
    private var pending = [UUID: Pending]()
    private var active = [UUID: Flow]()
    private var changes = FlowChanges()
    private var lost = 0
    private var desynced = false
    private let identities = IdentityCache()
    private var domains = DomainCache()
    // At most one timestamp per active, eligible socket. Never retained in history.
    private var domainStarts = [UUID: TimeInterval]()
    private var unresolved = [UUID: Data]()
    private var uptime: TimeInterval { ProcessInfo.processInfo.systemUptime }
    private var online: Bool { owner != nil && lastContact.duration(to: .now) < .seconds(3) }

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

    func keepObservationAlive() {
        guard let client = NSXPCConnection.current() else { return }
        state.sync {
            let uid = client.effectiveUserIdentifier
            guard ObservationLease.permits(policy: policy,
                sameConnection: observationClient === client,
                sameUser: owner == uid && consoleUser == uid,
                online: online, sinceExchange: lastExchange.duration(to: .now)) else { return }
            lastContact = .now
        }
    }

    func exchange(_ data: Data, reply: @escaping (Data) -> Void) {
        var uid: uid_t = 0
        guard let client = NSXPCConnection.current(),
              SCDynamicStoreCopyConsoleUser(nil, &uid, nil) != nil,
              uid == client.effectiveUserIdentifier, data.count <= 2_000_000,
              let req = try? JSONDecoder().decode(Request.self, from: data),
              req.decisions.count <= 128, (try? RuleArchive.validate(req.policy.rules)) != nil
        else { reply(Data()); return }
        if let scope = req.policy.trial {
            guard scope.pid == client.processIdentifier, req.policy.enabled,
                  req.policy.offline == .allow, !req.refresh else { reply(Data()); return }
        }
        let batch = state.sync { () -> Batch? in
            guard req.acceptable(continuing: owner == uid && online) else { return nil }
            if owner != uid || !online { reset() }
            if req.refresh { domains = DomainCache(); domainStarts.removeAll() }
            owner = uid
            lastContact = .now
            lastExchange = lastContact
            observationClient = client
            policy = req.policy
            fallback = OfflineRules(policy: policy, owner: uid, now: lastContact)
            sweep(answers: req.decisions)
            let full = req.refresh || desynced
            if full {
                changes.includeSnapshot(active)
                desynced = false
            }
            var batch = Batch(flows: Array(changes.rows.values), lost: lost, enabled: policy.enabled, snapshot: full)
            batch.build = Config.build
            batch.trialID = policy.trial?.id
            if !unresolved.isEmpty {
                batch.unresolved = unresolved.filter { changes.rows[$0.key] != nil }
                unresolved = unresolved.filter { active[$0.key] != nil }
            }
            changes.clear()
            lost = 0
            return batch
        }
        guard let batch else { reply(Data()); return }
        reply((try? JSONEncoder().encode(batch)) ?? Data())
    }

    private func reset(preserveOfflineRules: Bool = false) {
        if !preserveOfflineRules { fallback = nil }
        desynced = false
        for id in Array(pending.keys) { finish(id, .offline) }
        observationClient = nil
        owner = nil
        policy = Policy()
        changes = FlowChanges()
        active.removeAll()
        unresolved.removeAll()
        domains = DomainCache()
        domainStarts.removeAll()
        lost = 0
    }

    private func sweep(answers: [UUID: Bool] = [:]) {
        if let fallback, ContinuousClock.now >= fallback.expires || consoleUser != fallback.owner {
            reset()
            return
        }
        if !online {
            if owner != nil { reset(preserveOfflineRules: true) }
            return
        }
        for id in Array(pending.keys) {
            guard let item = pending[id], let flow = active[id] else { continue }
            if let action = policy.resolution(flow, expired: uptime >= item.expiry, answer: answers[id]) {
                finish(id, action)
            }
        }
    }

    private func publish(_ flow: Flow) {
        if !changes.publish(flow) {
            lost += 1
            desynced = true
        }
    }

    private func verdict(_ result: Outcome, flow: Flow) -> NEFilterNewFlowVerdict {
        if result.denied { return .drop() }
        let dns = flow.direction == "出站" && flow.transport == "UDP" && flow.port == 53
            && flow.namedHost != nil && result != .offline && result != .overload
        let allow = dns ? NEFilterNewFlowVerdict.filterDataVerdict(withFilterInbound: true,
            peekInboundBytes: 4096, filterOutbound: false, peekOutboundBytes: 0) : .allow()
        allow.shouldReport = true
        allow.statisticsReportFrequency = .medium
        return allow
    }

    private func finish(_ id: UUID, _ result: Outcome) {
        guard let item = pending.removeValue(forKey: id), var flow = active[id] else { return }
        flow.outcome = result
        flow.deadline = nil
        flow.closed = result.denied
        if flow.closed { domainStarts[id] = nil }
        active[id] = flow.closed ? nil : flow
        publish(flow)
        resumeFlow(item.socket, with: verdict(result, flow: flow))
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socket = flow as? NEFilterSocketFlow,
              let data = flow.sourceAppAuditToken ?? flow.sourceProcessAuditToken,
              data.count == MemoryLayout<audit_token_t>.size else { return .allow() }
        let token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        let uid = audit_token_to_euid(token)
        guard state.sync(execute: { online ? owner == uid : fallback?.owner == uid }) else { return .allow() }
        let proto = socket.socketProtocol == IPPROTO_TCP ? "TCP" : socket.socketProtocol == IPPROTO_UDP ? "UDP" : ""
        guard !proto.isEmpty else { return .allow() }
        var ip = "", port = 0, domain = socket.remoteHostname ?? ""
        if case let .hostPort(host, p) = socket.remoteFlowEndpoint {
            port = Int(p.rawValue)
            switch host {
            case .ipv4(let address): ip = "\(address)"
            case .ipv6(let address): ip = String("\(address)".prefix { $0 != "%" })
            case .name(let name, _): domain = Flow.endpointName(domain, name)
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
            if !online {
                guard let fallback, fallback.denies(record, uid: uid, console: consoleUser, now: .now) else {
                    return .allow()
                }
                return .drop()
            }
            guard uid == owner else { return .allow() }
            record.domainSchema = 1
            if let scope = policy.trial, scope.includes(record) { record.trialID = scope.id }
            else { domains.apply(&record, now: uptime) }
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
            if !record.closed {
                active[record.id] = record
                if record.trialID == nil, record.namedHost == nil, record.domainScope == .eligible {
                    domainStarts[record.id] = uptime
                }
            }
            publish(record)
            if app.source == "unknown", changes.rows[record.id] != nil || !record.closed {
                unresolved[record.id] = data
            }
            return outcome == .ask ? .pause() : verdict(outcome, flow: record)
        }
    }

    override func handleInboundData(from flow: NEFilterFlow, readBytesStartOffset offset: Int,
                                    readBytes: Data) -> NEFilterDataVerdict {
        let allow = NEFilterDataVerdict.allow()
        allow.shouldReport = true
        allow.statisticsReportFrequency = .medium
        guard offset == 0, let record = state.sync(execute: { active[flow.identifier] }),
              record.port == 53, record.transport == "UDP", record.direction == "出站",
              let name = record.namedHost else { return allow }
        let answers = DNSMetadata.answers(readBytes, expected: name)
        if !answers.isEmpty {
            state.sync {
                guard online, record.trialID == nil, active[record.id]?.start == record.start else { return }
                for answer in answers {
                    domains.remember(app: record.app, address: answer.address,
                                     hint: DomainHint(name: name, origin: .dnsAnswer),
                                     ttl: TimeInterval(answer.ttl), now: uptime)
                }
            }
        }
        return allow
    }

    override func handle(_ report: NEFilterReport) {
        guard let id = report.flow?.identifier,
              report.event == .flowClosed || report.event == .statistics else { return }
        state.async {
            guard var record = self.active[id] else { return }
            if let socket = report.flow as? NEFilterSocketFlow {
                let oldIP = record.ip, oldPort = record.port, oldName = record.domain
                if record.namedHost == nil, let name = Flow.hostname(socket.remoteHostname) {
                    record.domain = name
                }
                if case let .hostPort(host, port) = socket.remoteFlowEndpoint {
                    if record.port == 0 { record.port = Int(port.rawValue) }
                    switch host {
                    case .ipv4(let address): record.ip = address.debugDescription
                    case .ipv6(let address): record.ip = String(address.debugDescription.prefix { $0 != "%" })
                    case .name(let name, _): record.domain = Flow.endpointName(record.domain, name)
                    @unknown default: break
                    }
                }
                if record.trialID == nil && (oldIP != record.ip || oldPort != record.port || oldName != record.domain) {
                    self.domains.endpointChanged(&record, previousIP: oldIP, now: self.uptime)
                }
            }
            if let started = self.domainStarts[id] {
                self.domains.reconcile(&record, started: started, now: self.uptime)
                if report.event == .flowClosed || record.namedHost != nil { self.domainStarts[id] = nil }
            }
            record.received = UInt64(report.bytesInboundCount)
            record.sent = UInt64(report.bytesOutboundCount)
            record.closed = report.event == .flowClosed
            // Compare after resolving metadata. A close, zero first report or changed
            // domain still needs delivery even when byte counts are identical.
            guard record.needsDelivery(after: self.active[id]) else { return }
            if record.closed { self.pending[id] = nil }
            self.active[id] = record.closed ? nil : record
            self.publish(record)
        }
    }
}

autoreleasepool { NEProvider.startSystemExtensionMode() }
dispatchMain()
