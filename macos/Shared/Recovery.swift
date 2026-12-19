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
