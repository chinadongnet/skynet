import Foundation
import Darwin
import Combine

// Standalone diagnostics from the user's own application. No network or
// connection-history dependency. Never put the input or URL in an error.
enum DiagnosticError: Error {
    case scope, invalidFile, invalidRow, limit
    var message: String {
        switch self {
        case .scope: "请确认授权范围并填写有效的主机名。"
        case .invalidFile: "请选择本机可读的普通 TSV 文件。"
        case .invalidRow: "列名、字段或数值不符合脱敏格式，已拒绝整个文件。"
        case .limit: "文件超过 4 MiB 或 10,000 条记录。"
        }
    }
}

struct DiagnosticScope {
    private let allowed: Set<String>
    private let denied: Set<String>
    private static let sensitive: Set<String> = [
        "auth", "login", "signin", "sso", "oauth", "oauth2", "oidc", "identity", "accounts", "account",
        "bank", "banking", "pay", "payment", "payments", "checkout", "billing", "wallet",
        "health", "healthcare", "medical", "hospital", "patient", "clinic", "pharmacy"
    ]

    private static func host(_ value: String) throws -> String {
        guard value.utf8.count <= 253, value.utf8.allSatisfy({ $0 < 128 }) else { throw DiagnosticError.scope }
        let name = value.lowercased()
        let labels = name.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, labels.last?.first?.isLetter == true,
              labels.allSatisfy({ label in
                  (1...63).contains(label.count) && label.first != "-" && label.last != "-" &&
                  !label.hasPrefix("xn--") && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
              }) else { throw DiagnosticError.scope }
        return name
    }

    init(allowed: String, denied: String, consent: Bool) throws {
        func parse(_ input: String) throws -> Set<String> {
            guard input.utf8.count <= 4096 else { throw DiagnosticError.scope }
            let values = input.split { $0 == "," || $0 == "，" || $0.isWhitespace }
            guard values.count <= 32 else { throw DiagnosticError.scope }
            return try Set(values.map { try Self.host(String($0)) })
        }
        guard consent else { throw DiagnosticError.scope }
        self.allowed = try parse(allowed)
        self.denied = try parse(denied)
        guard self.allowed.contains(where: permits) else { throw DiagnosticError.scope }
    }

    private func permits(_ host: String) -> Bool {
        guard allowed.contains(host),
              !host.split(whereSeparator: { $0 == "." || $0 == "-" }).contains(where: { Self.sensitive.contains(String($0)) })
        else { return false }
        return !denied.contains { host == $0 || host.hasSuffix("." + $0) }
    }

    func approved(_ host: String) throws -> String? {
        guard let normalized = try? Self.host(host) else { throw DiagnosticError.invalidRow }
        return permits(normalized) ? normalized : nil
    }
}

struct HTTPMetric: Identifiable {
    static let methods = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
    let id: Int
    let time: Date
    let host: String
    let method: String
    let status: Int
    let durationMS: Int
    let received: Int
    let sent: Int
}

struct DiagnosticSnapshot {
    static let header = "timestamp_ms\thost\tmethod\tstatus\tduration_ms\treceived_bytes\tsent_bytes"
    static let byteLimit = 4 * 1024 * 1024
    static let rowLimit = 10_000
    let rows: [HTTPMetric]
    let excluded: Int
    let hosts: [String]

    static func read(_ url: URL, scope: DiagnosticScope) throws -> Self {
        try Task.checkCancellation()
        guard url.isFileURL, url.pathExtension.lowercased() == "tsv",
              (try? url.resourceValues(forKeys: [.volumeIsLocalKey]).volumeIsLocal) == true
        else { throw DiagnosticError.invalidFile }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw DiagnosticError.invalidFile }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw DiagnosticError.invalidFile }
        guard info.st_size <= byteLimit else { throw DiagnosticError.limit }
        guard let data = try? file.read(upToCount: byteLimit + 1), data.count == info.st_size
        else { throw DiagnosticError.invalidFile }
        return try parse(data, scope: scope)
    }

    static func parse(_ data: Data, scope: DiagnosticScope) throws -> Self {
        guard data.count <= byteLimit else { throw DiagnosticError.limit }
        var lines = data.split(separator: 10, maxSplits: rowLimit + 2, omittingEmptySubsequences: false)
        if lines.last?.isEmpty == true { lines.removeLast() }
        guard lines.count <= rowLimit + 1 else { throw DiagnosticError.limit }
        func text(_ bytes: Data) throws -> String {
            let line = bytes.last == 13 ? bytes.dropLast() : bytes
            guard line.count <= 512, line.allSatisfy({ $0 == 9 || (32...126).contains($0) })
            else { throw DiagnosticError.invalidRow }
            return String(decoding: line, as: UTF8.self)
        }
        guard let first = lines.first, try text(first) == header else { throw DiagnosticError.invalidRow }
        func number(_ value: Substring, _ range: ClosedRange<Int>) throws -> Int {
            guard value.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(value), range.contains(n)
            else { throw DiagnosticError.invalidRow }
            return n
        }
        var rows = [HTTPMetric](), excluded = 0
        for (i, line) in lines.dropFirst().enumerated() {
            try Task.checkCancellation()
            let cells = try text(line).split(separator: "\t", omittingEmptySubsequences: false)
            guard cells.count == 7, HTTPMetric.methods.contains(String(cells[2])) else { throw DiagnosticError.invalidRow }
            let instant = try number(cells[0], 0...253402300799999)
            let status = try number(cells[3], 100...599)
            let elapsed = try number(cells[4], 0...86400000)
            let rx = try number(cells[5], 0...Int.max)
            let tx = try number(cells[6], 0...Int.max)
            guard let host = try scope.approved(String(cells[1])) else { excluded += 1; continue }
            rows.append(HTTPMetric(id: i, time: Date(timeIntervalSince1970: Double(instant) / 1000),
                                   host: host, method: String(cells[2]), status: status,
                                   durationMS: elapsed, received: rx, sent: tx))
        }
        return Self(rows: rows, excluded: excluded, hosts: Set(rows.map(\.host)).sorted())
    }
}

struct DiagnosticQuery: Equatable {
    var host = "", method = "", lower = "", upper = ""
    var useTime = false
    var start = Calendar.current.dateInterval(of: .minute, for: Date())!.start.addingTimeInterval(-3600)
    var end = Calendar.current.dateInterval(of: .minute, for: Date())!.end
    private var range: ClosedRange<Int>? {
        guard let a = Int(lower.isEmpty ? "100" : lower), let b = Int(upper.isEmpty ? "599" : upper),
              100 <= a, a <= b, b <= 599 else { return nil }
        return a...b
    }
    var valid: Bool { range != nil && (!useTime || start < end) }

    func filtered(_ snapshot: DiagnosticSnapshot) -> [HTTPMetric] {
        guard valid, let range else { return [] }
        return snapshot.rows.filter {
            (host.isEmpty || host == $0.host) && (method.isEmpty || method == $0.method)
                && range.contains($0.status) && (!useTime || ($0.time >= start && $0.time < end))
        }
    }
    static let size = 12
    static func pages(_ count: Int) -> Int { max(1, (count + size - 1) / size) }
    static func page(_ rows: [HTTPMetric], _ index: Int) -> [HTTPMetric] {
        guard index >= 0 && index < pages(rows.count) else { return [] }
        return Array(rows.dropFirst(index * size).prefix(size))
    }
}


@MainActor
final class DiagnosticSession: ObservableObject {
    @Published private(set) var snapshot: DiagnosticSnapshot?
    @Published private(set) var loading = false
    @Published private(set) var error: DiagnosticError?
    private var task: Task<Void, Never>?
    private var generation = UUID()

    func close() {
        generation = UUID()
        task?.cancel()
        task = nil
        loading = false
        snapshot = nil
        error = nil
    }

    func load(_ url: URL, scope: DiagnosticScope) {
        close()
        let token = generation
        loading = true
        task = Task.detached(priority: .userInitiated) { [weak self] in
            let result: Result<DiagnosticSnapshot, DiagnosticError>
            do { result = .success(try DiagnosticSnapshot.read(url, scope: scope)) }
            catch { result = .failure(error as? DiagnosticError ?? .invalidFile) }
            guard !Task.isCancelled else { return }
            await self?.finish(result, token: token)
        }
    }

    private func finish(_ result: Result<DiagnosticSnapshot, DiagnosticError>, token: UUID) {
        guard token == generation else { return }
        task = nil
        loading = false
        switch result {
        case .success(let snapshot): self.snapshot = snapshot
        case .failure(let error): self.error = error
        }
    }
}
