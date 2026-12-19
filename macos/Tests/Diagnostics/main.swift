import Foundation

@main
struct DiagnosticTests {
    @MainActor
    static func main() async throws {
        var checks = 0
        func check(_ passed: Bool, _ message: String) {
            guard passed else { fatalError(message) }
            checks += 1
        }
        func rejected(_ body: () throws -> Void) -> Bool {
            do { try body(); return false } catch is DiagnosticError { return true } catch { return false }
        }
        func grant(_ hosts: String, _ denied: String = "", consent: Bool = true) throws -> DiagnosticScope {
            try DiagnosticScope(allowed: hosts, denied: denied, consent: consent)
        }
        check(rejected { _ = try grant("api.example.org", consent: false) }, "consent is mandatory")
        for host in ["", "*.example.org", "127.0.0.1", "api..org", "https://api.example.org",
                     "api.example.org:443", "api.example.org/a", "a@api.example.org", "a.example.org.",
                     "xn--foo.example.org", "api。example.org", "login.example.org", "id-pay.example.org",
                     "www.health.example.org", "api.example.org?x=1"] {
            check(rejected { _ = try grant(host) }, "reject invalid or sensitive scope")
        }
        check(rejected { _ = try grant("a.x.example.org", "X.example.org") }, "subdomain denied")
        let scope = try grant("api.example.org,static.example.org,auth.example.org,sub.x.example.org", "x.example.org")
        let header = DiagnosticSnapshot.header
        let line = "1710000000000\tAPI.example.org\tGET\t200\t31\t0\t128"
        func parse(_ rows: [String]) throws -> DiagnosticSnapshot {
            try DiagnosticSnapshot.parse(Data(([header] + rows).joined(separator: "\n").utf8), scope: scope)
        }
        let mixed = try parse(["API.example.org", "sub.x.example.org", "auth.example.org",
                               "api.example.org.evil.test", "notapi.example.org", "sub.api.example.org"]
            .map { line.replacingOccurrences(of: "API.example.org", with: $0) })
        check(mixed.hosts == ["api.example.org"] && mixed.rows.count == 1 && mixed.excluded == 5, "scope precedence")
        check(mixed.rows[0].received == 0 && mixed.rows[0].sent == 128, "zero and nonzero bytes")
        let crlf = try DiagnosticSnapshot.parse(Data((header + "\r\n" + line + "\r\n").utf8), scope: scope)
        check(crlf.rows.count == 1, "Windows line endings")
        for (token, replacement) in [("200", "600"), ("200", "99"), ("GET", "OTHER"), ("GET", "GET /private"),
                                     ("31", "-1"), ("31", "86400001"), ("128", "18446744073709551616"),
                                     ("1710000000000", "-9"), ("API.example.org", "api.example.org?private")] {
            check(rejected { _ = try parse([line, line.replacingOccurrences(of: token, with: replacement)]) },
                  "reject the entire file on malformed rows")
        }
        check(rejected { _ = try parse([line + "\textra"]) }, "no extra columns")
        check(rejected { _ = try parse(["a\tb"]) }, "missing columns")
        check(rejected { _ = try DiagnosticSnapshot.parse(Data((header + "\tpath\n").utf8), scope: scope) }, "exact header")
        check(rejected { _ = try DiagnosticSnapshot.parse(Data(repeating: 0, count: 4194305), scope: scope) }, "size bound")
        check(rejected { _ = try parse(Array(repeating: line, count: 10001)) }, "row bound")
        let many = try parse(Array(repeating: line, count: 10000))
        check(many.rows.count == 10000 && DiagnosticQuery.pages(10000) == 834, "max rows and page count")
        check(DiagnosticQuery.page(many.rows, 833).map(\.id) == [9996,9997,9998,9999], "last partial page")
        check(DiagnosticQuery.page(many.rows, Int.max).isEmpty && DiagnosticQuery.page([], -1).isEmpty, "invalid page")
        let snapshot = try parse([line, "1710000001000\tstatic.example.org\tPOST\t404\t100\t511\t42",
                                  "1710000002000\tstatic.example.org\tPOST\t404\t123\t388\t39"])
        var q = DiagnosticQuery(host: "static.example.org", method: "POST", lower: "404", upper: "404", useTime: true,
                                start: snapshot.rows[1].time, end: snapshot.rows[2].time)
        check(q.filtered(snapshot).map(\.id) == [1], "time half-open and status inclusive")
        q.method = "GET"
        check(q.filtered(snapshot).isEmpty, "method filter")
        q.method = ""
        q.host = "api.example.org"
        check(q.filtered(snapshot).isEmpty, "host filter")
        q.host = ""
        q.lower = "405"
        check(!q.valid && q.filtered(snapshot).isEmpty, "invalid status range")
        q.lower = ""
        q.start = q.end
        check(!q.valid, "invalid time interval")
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("fixture.tsv")
        let source = Data((header + "\n" + line).utf8)
        try source.write(to: file)
        let link = folder.appendingPathComponent("alias.tsv")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        check(rejected { _ = try DiagnosticSnapshot.read(link, scope: scope) }, "symlink")
        let session = DiagnosticSession()
        check(!session.loading && session.snapshot == nil, "disabled initially")
        session.load(file, scope: scope)
        session.close()
        try await Task.sleep(for: .milliseconds(40))
        check(!session.loading && session.error == nil && session.snapshot == nil, "cancel discards late completions")
        session.load(file, scope: scope)
        for _ in 0..<100 where session.loading { try await Task.sleep(for: .milliseconds(10)) }
        check(session.snapshot?.rows.count == 1 && session.error == nil, "real local file")
        check(try Data(contentsOf: file) == source, "no writes to input")
        session.close()
        check(session.snapshot == nil && session.error == nil, "close clears snapshot")
        try Data("private-marker".utf8).write(to: file)
        session.load(file, scope: scope)
        for _ in 0..<100 where session.loading { try await Task.sleep(for: .milliseconds(10)) }
        check(session.snapshot == nil && session.error == .invalidRow &&
              session.error?.message.contains("private-marker") == false, "no raw content in errors")
        // Follow mode uses the same seven columns and exclusions as the static import.
        let failed = "1710000002000\tstatic.example.org\tPOST\t503\t125\t100\t10"
        let denied = line.replacingOccurrences(of: "API.example.org", with: "auth.example.org")
        var tail = DiagnosticTail(scope: scope)
        let initial = try tail.append(Data((header + "\r\n" + line + "\n" + denied + "\n" + failed.prefix(8)).utf8))
        check(initial?.rows.count == 1 && initial?.excluded == 1, "complete rows only")
        check(try tail.append(Data((failed.dropFirst(8) + "\r").utf8)) == nil, "split CRLF")
        let second = try tail.append(Data("\n".utf8))!
        check(second.rows.map(\.id) == [2,0] && second.excluded == 1, "stable IDs, newest first")
        let totals = DiagnosticTotals(second.rows)
        check(totals.averageMS == 78 && totals.serverErrors == 1 && totals.clientErrors == 0, "average and errors")
        check(totals.received == 100 && totals.sent == 138, "byte totals")
        check(DiagnosticTotals([]).averageMS == nil, "empty selection")
        check(DiagnosticTotals(DiagnosticQuery(upper: "299").filtered(second)).serverErrors == 0, "filtered totals")
        check(DiagnosticTotals(snapshot.rows).clientErrors == 2, "4xx total")
        let maxLine = "1710000000000\tapi.example.org\tGET\t200\t31\t9223372036854775807\t9223372036854775807"
        let wide = try parse([maxLine, maxLine, maxLine])
        check(DiagnosticTotals(wide.rows).sent == UInt128(Int.max) * 3, "wide counters")
        let bulk = try tail.append(Data(String(repeating: line + "\n", count: 10000).utf8))!
        check(bulk.rows.count == 10000 && bulk.rows.first?.id == 10002 && bulk.rows.last?.id == 3,
              "rolling window keeps only the newest records")
        check(bulk.hosts == ["api.example.org"], "evicted hosts leave the list")
        check(rejected { _ = try tail.append(Data(repeating: 65, count: 514)) }, "bounded partial line")
        check(rejected { _ = try tail.append(Data((line + "\textra\n").utf8)) }, "strict validation on append")
        check(rejected { _ = try tail.append(Data(repeating: 65, count: 4194305)) }, "bounded increment")

        func write(_ value: String) throws {
            let writer = try FileHandle(forWritingTo: file)
            defer { try? writer.close() }
            try writer.seekToEnd()
            try writer.write(contentsOf: Data(value.utf8))
        }
        func until(_ done: () -> Bool) async throws -> Bool {
            for _ in 0..<150 {
                if done() { return true }
                try await Task.sleep(for: .milliseconds(20))
            }
            return done()
        }
        let liveFile = Data((header + "\n" + line + "\n").utf8)
        try liveFile.write(to: file)
        session.load(file, scope: scope, follow: true)
        check(try await until { session.snapshot?.rows.count == 1 }, "initial live load")
        check(session.following && !session.paused, "explicit follow")
        try write(failed + "\n" + denied + "\n")
        check(try await until { session.snapshot?.rows.count == 2 }, "append notification")
        check(session.snapshot?.excluded == 1, "scope remains enforced")
        session.togglePause()
        try write(line + "\n")
        try await Task.sleep(for: .milliseconds(500))
        check(session.paused && session.snapshot?.rows.count == 2, "pause fixes visible snapshot")
        session.togglePause()
        check(try await until { session.snapshot?.rows.count == 3 }, "resume catches up once")
        try write("not-a-row\n")
        check(try await until { session.error == .invalidRow }, "malformed stream stops")
        check(!session.following && session.snapshot == nil, "bad input clears data")
        try liveFile.write(to: file)
        session.load(file, scope: scope, follow: true)
        check(try await until { session.snapshot != nil }, "reopen after error")
        try liveFile.write(to: file, options: .atomic)
        check(try await until { session.error == .changed }, "replacement requires new grant")
        check(session.snapshot == nil && !session.following, "no transfer to replacement")
        session.load(file, scope: scope, follow: true)
        check(try await until { session.snapshot != nil }, "fresh grant")
        let writer = try FileHandle(forWritingTo: file)
        try writer.truncate(atOffset: 0)
        try writer.close()
        check(try await until { session.error == .changed }, "truncate stops follow")
        try liveFile.write(to: file)
        session.load(file, scope: scope, follow: true)
        check(try await until { session.snapshot != nil }, "ready before cancellation")
        session.togglePause()
        try write(failed + "\n")
        session.close()
        session.load(file, scope: scope)
        check(try await until { session.snapshot?.rows.count == 2 }, "switch to static mode")
        try write(line + "\n")
        try await Task.sleep(for: .milliseconds(400))
        check(!session.following && !session.paused && session.snapshot?.rows.count == 2,
              "old watcher cannot update later one-shot preview")
        session.close()
        print("PASS \(checks) HTTP diagnostics checks")
    }
}
