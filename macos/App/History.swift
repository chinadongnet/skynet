import Foundation
import SQLite3

final class History {
    private var db: OpaquePointer?
    private let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private var failure: NSError {
        NSError(domain: "Skynet.History", code: Int(sqlite3_errcode(db)),
                userInfo: [NSLocalizedDescriptionKey: String(cString: sqlite3_errmsg(db))])
    }
    init(_ file: String) throws {
        guard sqlite3_open(file, &db) == SQLITE_OK else { throw failure }
        try execute("CREATE TABLE IF NOT EXISTS flows (id TEXT PRIMARY KEY, started REAL, keywords TEXT, payload BLOB)")
        try execute("CREATE INDEX IF NOT EXISTS flows_by_date ON flows(started DESC)")
    }
    deinit { sqlite3_close(db) }
    private func execute(_ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw failure }
    }
    func record(_ flows: [Flow]) throws {
        guard !flows.isEmpty else { return }
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "INSERT OR REPLACE INTO flows VALUES(?,?,?,?)", -1, &stmt, nil) == SQLITE_OK else { throw failure }
        defer { sqlite3_finalize(stmt) }
        try execute("BEGIN")
        do {
            for f in flows {
                sqlite3_reset(stmt)
                let payload = try JSONEncoder().encode(f)
                sqlite3_bind_text(stmt, 1, f.id.uuidString, -1, transient)
                sqlite3_bind_double(stmt, 2, f.start.timeIntervalSince1970)
                sqlite3_bind_text(stmt, 3, f.search.lowercased(), -1, transient)
                _ = payload.withUnsafeBytes { sqlite3_bind_blob(stmt, 4, $0.baseAddress, Int32($0.count), transient) }
                guard sqlite3_step(stmt) == SQLITE_DONE else { throw failure }
            }
            try execute("DELETE FROM flows WHERE rowid IN (SELECT rowid FROM flows ORDER BY started DESC LIMIT -1 OFFSET 10000)")
            try execute("COMMIT")
        } catch {
            try? execute("ROLLBACK")
            throw error
        }
    }
    func find(_ query: String) throws -> [Flow] {
        var stmt: OpaquePointer?
        let sql = "SELECT payload FROM flows WHERE instr(keywords,?) > 0 ORDER BY started DESC LIMIT 500"
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK else { throw failure }
        defer { sqlite3_finalize(stmt) }
        sqlite3_bind_text(stmt, 1, query.lowercased(), -1, transient)
        var rows = [Flow]()
        while true {
            let status = sqlite3_step(stmt)
            if status == SQLITE_DONE { return rows }
            guard status == SQLITE_ROW, let bytes = sqlite3_column_blob(stmt, 0) else { throw failure }
            let data = Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, 0)))
            rows.append(try JSONDecoder().decode(Flow.self, from: data))
        }
    }
    func clear() throws { try execute("DELETE FROM flows") }
}
