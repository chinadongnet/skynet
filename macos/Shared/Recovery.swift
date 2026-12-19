import Foundation

// Unknown preferences must not imply that local observation is authorized to start.
enum CaptureSource { case checking, local, system }

// Time is monotonic. Old timeouts and callbacks cannot mutate a newer session.
struct Recovery {
    private(set) var failures = 0
    private(set) var nextAttempt: TimeInterval = 0
    private(set) var needsSnapshot = true
    private(set) var flight: UUID?

    mutating func begin(now: TimeInterval) -> UUID? {
        guard flight == nil, now >= nextAttempt else { return nil }
        let id = UUID()
        flight = id
        return id
    }

    mutating func fail(_ id: UUID, now: TimeInterval) -> Bool {
        guard flight == id else { return false }
        flight = nil
        needsSnapshot = true
        failures += 1
        nextAttempt = now + [0.5, 1, 2, 4][min(failures - 1, 3)]
        return true
    }

    mutating func accept(_ id: UUID, batch: Batch, expectedBuild: String) -> Bool {
        guard flight == id, batch.build == expectedBuild,
              !needsSnapshot || (batch.snapshot && !batch.enabled) else { return false }
        self = Recovery()
        needsSnapshot = false
        return true
    }

    var shouldReload: Bool { failures == 3 || (failures > 3 && failures.isMultiple(of: 8)) }
}

// A ping can only bridge a short UI stall in an existing observation session.
// It cannot establish a session, drain events, change policy or answer prompts.
enum ObservationLease {
    static let limit: Duration = .seconds(15)
    static func permits(policy: Policy, sameConnection: Bool, sameUser: Bool,
                        online: Bool, sinceExchange: Duration) -> Bool {
        sameConnection && sameUser && online && !policy.enabled && policy.trial == nil &&
            sinceExchange >= .zero && sinceExchange < limit
    }
}

final class ObservationHeartbeat {
    private let queue = DispatchQueue(label: "dev.skynet.observation-heartbeat", qos: .utility)
    private let timer: DispatchSourceTimer
    private var lastReply: ContinuousClock.Instant?
    init(send: @escaping () -> Void) {
        timer = DispatchSource.makeTimerSource(queue: queue)
        timer.setEventHandler { [weak self] in
            guard let self, let last = self.lastReply else { return }
            let age = last.duration(to: .now)
            if age >= ObservationLease.limit {
                self.timer.schedule(deadline: .distantFuture)
            } else if age >= .seconds(1) {
                send()
            }
        }
        timer.resume()
    }
    func acknowledged() {
        let now = ContinuousClock.now
        queue.async { [weak self] in
            self?.lastReply = now
            // Healthy 500 ms polls postpone the timer without sending extra IPC.
            self?.timer.schedule(deadline: .now() + .milliseconds(1100),
                                 repeating: .seconds(1), leeway: .milliseconds(50))
        }
    }
    deinit { timer.cancel() }
}
