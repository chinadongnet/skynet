import Foundation
import SQLite3
import Darwin

enum HistoryRetention: Int, CaseIterable {
    case countOnly = 0, day = 1, week = 7, month = 30
    var title: String { self == .countOnly ? "仅限制条数（默认）" : "最近 \(rawValue) 天" }
    func cutoff(_ now: Date) -> Date? {
        self == .countOnly ? nil : now.addingTimeInterval(-Double(rawValue) * 86400)
    }
}

// Owned by the serial storage worker. Failed writes stay pending, newer counters win.
struct HistoryBuffer {
    private(set) var pending = [UUID: Flow]()
    mutating func stage(_ rows: [Flow]) -> Int {
        for row in rows { pending[row.id] = row }
        let overflow = max(0, pending.count - History.limit)
        if overflow > 0 {
            let latest = pending.values.sorted(by: History.newer).prefix(History.limit)
            pending = Dictionary(uniqueKeysWithValues: latest.map { ($0.id, $0) })
        }
        return overflow
    }
    mutating func drain(_ write: ([Flow]) throws -> Void) rethrows {
        guard !pending.isEmpty else { return }
        try write(Array(pending.values))
        pending.removeAll(keepingCapacity: true)
    }
}

final class History {
    static let limit = 10_000
    static func newer(_ a: Flow, _ b: Flow) -> Bool {
        a.start == b.start ? a.id.uuidString > b.id.uuidString : a.start > b.start
    }
    private var db: OpaquePointer?
    private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private var failure: NSError {
        NSError(domain: "Skynet.History", code: Int(sqlite3_errcode(db)),
                userInfo: [NSLocalizedDescriptionKey: String(cString: sqlite3_errmsg(db))])
    }
    private(set) var retention = HistoryRetention.countOnly
    init(_ file: String, readOnly: Bool = false, now: Date = Date()) throws {
        let flags = readOnly ? SQLITE_OPEN_READONLY : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE)
        guard sqlite3_open_v2(file, &db, flags, nil) == SQLITE_OK else { throw failure }
        sqlite3_busy_timeout(db, 1000)
        if readOnly { return }
        try execute("CREATE TABLE IF NOT EXISTS flows (id TEXT PRIMARY KEY, started REAL, keywords TEXT, payload BLOB)")
        try execute("CREATE INDEX IF NOT EXISTS flows_by_time_id ON flows(started DESC, id DESC)")
        try execute("DROP INDEX IF EXISTS flows_by_date")
        try execute("CREATE TABLE IF NOT EXISTS history_settings (id INTEGER PRIMARY KEY CHECK(id=1), days INTEGER NOT NULL)")
        retention = try readRetention()
        try expire(now: now)
    }
    private func readRetention() throws -> HistoryRetention {
        let stmt = try prepare("SELECT COALESCE((SELECT days FROM history_settings WHERE id=1),0)")
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_step(stmt) == SQLITE_ROW, let saved = HistoryRetention(rawValue: Int(sqlite3_column_int64(stmt, 0)))
        else { throw CocoaError(.fileReadCorruptFile) }
        return saved
    }
    deinit { sqlite3_close(db) }
    private func execute(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw failure }
    }
    private func prepare(_ sql: String) throws -> OpaquePointer {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw failure }
        return stmt
    }
    private func transaction(_ body: () throws -> Void) throws {
        try execute("BEGIN IMMEDIATE")
        do {
            try body()
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }
    private func prune(_ policy: HistoryRetention, now: Date) throws {
        guard let cutoff = policy.cutoff(now) else { return }
        let stmt = try prepare("DELETE FROM flows WHERE started < ?")
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_bind_double(stmt, 1, cutoff.timeIntervalSince1970) == SQLITE_OK,
              sqlite3_step(stmt) == SQLITE_DONE else { throw failure }
    }
    func expire(now: Date = Date()) throws { try prune(retention, now: now) }
    func setRetention(_ policy: HistoryRetention, now: Date = Date()) throws {
        try transaction {
            try execute("INSERT OR REPLACE INTO history_settings VALUES(1,\(policy.rawValue))")
            try prune(policy, now: now)
        }
        retention = policy
    }
    func record(_ flows: [Flow], now: Date = Date()) throws {
        guard !flows.isEmpty else { return }
        // Counter updates must not touch the rowid, UUID or chronological index.
        let upsert = try prepare("""
            INSERT INTO flows(id, started, keywords, payload) VALUES(?,?,?,?)
            ON CONFLICT(id) DO UPDATE SET keywords=excluded.keywords, payload=excluded.payload
            WHERE flows.started=excluded.started
            """)
        defer { sqlite3_finalize(upsert) }
        let reschedule = try prepare("UPDATE flows SET started=?2, keywords=?3, payload=?4 WHERE id=?1")
        defer { sqlite3_finalize(reschedule) }
        let encoder = JSONEncoder()
        let cutoff = retention.cutoff(now) ?? .distantPast
        try transaction {
            for f in flows where f.start >= cutoff {
                let payload = try encoder.encode(f)
                let id = f.id.uuidString, keywords = f.search.lowercased()
                func write(_ stmt: OpaquePointer) throws {
                    sqlite3_reset(stmt)
                    guard sqlite3_bind_text(stmt, 1, id, -1, transient) == SQLITE_OK,
                          sqlite3_bind_double(stmt, 2, f.start.timeIntervalSince1970) == SQLITE_OK,
                          sqlite3_bind_text(stmt, 3, keywords, -1, transient) == SQLITE_OK,
                          payload.withUnsafeBytes({ sqlite3_bind_blob(stmt, 4, $0.baseAddress, Int32($0.count), transient) }) == SQLITE_OK,
                          sqlite3_step(stmt) == SQLITE_DONE else { throw failure }
                }
                try write(upsert)
                // The upsert's WHERE clause skips only an ID with a different start.
                if sqlite3_changes(db) == 0 { try write(reschedule) }
            }
            try expire(now: now)
            let count = try prepare("SELECT count(*) FROM flows")
            defer { sqlite3_finalize(count) }
            guard sqlite3_step(count) == SQLITE_ROW else { throw failure }
            let overflow = sqlite3_column_int64(count, 0) > Int64(Self.limit)
            sqlite3_reset(count)
            if overflow {
                try execute("DELETE FROM flows WHERE rowid IN (SELECT rowid FROM flows ORDER BY started DESC, id DESC LIMIT -1 OFFSET \(Self.limit))")
            }
        }
    }
    func find(_ query: String, limit: Int = 500) throws -> [Flow] {
        try mapRows(query, limit: limit) { $0 }
    }

    // Decode directly into the requested snapshot. Avoid a second 10k-element Flow array.
    func mapRows<T>(_ query: String, limit: Int, transform: (Flow) -> T) throws -> [T] {
        let stmt = try prepare("SELECT payload FROM flows WHERE (?1='' OR instr(keywords,?1)>0) ORDER BY started DESC, id DESC LIMIT ?2")
        defer { sqlite3_finalize(stmt) }
        guard sqlite3_bind_text(stmt, 1, query.lowercased(), -1, transient) == SQLITE_OK,
              sqlite3_bind_int(stmt, 2, Int32(min(Self.limit, max(0, limit)))) == SQLITE_OK else { throw failure }
        var rows = [T]()
        let decoder = JSONDecoder()
        while true {
            let status = sqlite3_step(stmt)
            if status == SQLITE_DONE { return rows }
            guard status == SQLITE_ROW, let bytes = sqlite3_column_blob(stmt, 0) else { throw failure }
            let data = Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0)))
            rows.append(transform(try decoder.decode(Flow.self, from: data)))
        }
    }
    func clear() throws { try execute("DELETE FROM flows") }
}

// A portable snapshot, never restored into the live database or the rule store.
struct HistoryArchive: Codable {
    static let maxBytes = 32 * 1024 * 1024
    var version = 1
    var savedAt: Date
    var flows: [Flow]

    private static func decode(_ data: Data) throws -> Self {
        guard data.count <= maxBytes else { throw CocoaError(.fileReadTooLarge) }
        let archive = try JSONDecoder().decode(Self.self, from: data)
        let validDates = Date(timeIntervalSince1970: 0)...Date.distantFuture
        guard archive.version == 1, validDates.contains(archive.savedAt),
              archive.flows.count <= History.limit,
              Set(archive.flows.map(\.id)).count == archive.flows.count,
              archive.flows.allSatisfy({ validDates.contains($0.start) && (0...65535).contains($0.port) })
        else { throw CocoaError(.fileReadCorruptFile) }
        return archive
    }
    static func open(_ url: URL) throws -> Self {
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard info.isRegularFile == true, let size = info.fileSize, size <= maxBytes else {
            throw CocoaError(.fileReadTooLarge)
        }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var result = try decode(file.read(upToCount: maxBytes + 1) ?? Data())
        result.flows.sort(by: History.newer)
        return result
    }
    func save(_ url: URL) throws {
        let parent = url.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL.path
        let store = URL.applicationSupportDirectory.appendingPathComponent("Skynet")
            .resolvingSymlinksInPath().standardizedFileURL.path
        guard url.pathExtension.lowercased() == "json", parent != store, !parent.hasPrefix(store + "/")
        else { throw CocoaError(.fileWriteInvalidFileName) }
        let data = try JSONEncoder().encode(self)
        _ = try Self.decode(data)
        let temp = url.deletingLastPathComponent().appendingPathComponent(".skynet-\(UUID()).tmp")
        let fd = Darwin.open(temp.path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { try? FileManager.default.removeItem(at: temp) }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        try file.write(contentsOf: data)
        try file.synchronize()
        try file.close()
        guard try Data(contentsOf: temp) == data else { throw CocoaError(.fileWriteUnknown) }
        guard rename(temp.path, url.path) == 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
    }
}

// Sleep and console-user changes may overlap or arrive in either order.
struct CaptureState {
    enum Event { case sleep, wake, resign, activate }
    private var sleeping = false
    private var inactive = false
    var paused: Bool { sleeping || inactive }

    // A wake may arrive without a preceding sleep notification. Still renew the snapshot.
    mutating func transition(_ event: Event) -> Bool {
        let previous = paused
        switch event {
        case .sleep: sleeping = true
        case .wake: sleeping = false
        case .resign: inactive = true
        case .activate: inactive = false
        }
        return previous != paused || (event == .wake && !paused)
    }
}
