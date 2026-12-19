import Foundation
import Darwin
import Combine

// Standalone diagnostics from the user's own application. No network or
// connection-history dependency. Never put the input or URL in an error.
enum DiagnosticError: Error {
    case scope, invalidFile, invalidRow, limit, changed
    var message: String {
        switch self {
        case .scope: "请确认授权范围并填写有效的主机名。"
        case .invalidFile: "请选择本机可读的普通 TSV 文件。"
        case .invalidRow: "列名、字段或数值不符合脱敏格式，已拒绝整个文件。"
        case .limit: "文件或单批新增数据超过 4 MiB 或 10,000 条记录。"
        case .changed: "文件已移动、替换、截短或不可用。已停止跟随，请重新选择。"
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

    fileprivate static func openFile(_ url: URL) throws -> FileHandle {
        try Task.checkCancellation()
        guard url.isFileURL, url.pathExtension.lowercased() == "tsv",
              (try? url.resourceValues(forKeys: [.volumeIsLocalKey]).volumeIsLocal) == true
        else { throw DiagnosticError.invalidFile }
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { throw DiagnosticError.invalidFile }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG else { throw DiagnosticError.invalidFile }
        guard info.st_size <= byteLimit else { throw DiagnosticError.limit }
        return file
    }

    static func read(_ url: URL, scope: DiagnosticScope) throws -> Self {
        let file = try openFile(url)
        defer { try? file.close() }
        var info = stat()
        guard fstat(file.fileDescriptor, &info) == 0,
              let data = try? file.read(upToCount: byteLimit + 1), data.count == info.st_size
        else { throw DiagnosticError.invalidFile }
        return try parse(data, scope: scope)
    }

    static func parse(_ data: Data, scope: DiagnosticScope) throws -> Self {
        guard data.count <= byteLimit else { throw DiagnosticError.limit }
        return try decode(data, scope: scope, firstID: 0, expectsHeader: true)
    }

    fileprivate static func decode(_ data: Data, scope: DiagnosticScope, firstID: Int,
                                   expectsHeader: Bool) throws -> Self {
        var lines = data.split(separator: 10, maxSplits: rowLimit + 2, omittingEmptySubsequences: false)
        if lines.last?.isEmpty == true { lines.removeLast() }
        guard lines.count <= rowLimit + (expectsHeader ? 1 : 0) else { throw DiagnosticError.limit }
        func text(_ bytes: Data) throws -> String {
            let line = bytes.last == 13 ? bytes.dropLast() : bytes
            guard line.count <= 512, line.allSatisfy({ $0 == 9 || (32...126).contains($0) })
            else { throw DiagnosticError.invalidRow }
            return String(decoding: line, as: UTF8.self)
        }
        if expectsHeader {
            guard let first = lines.first, try text(first) == header else { throw DiagnosticError.invalidRow }
        }
        func number(_ value: Substring, _ range: ClosedRange<Int>) throws -> Int {
            guard value.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(value), range.contains(n)
            else { throw DiagnosticError.invalidRow }
            return n
        }
        var rows = [HTTPMetric](), excluded = 0
        for (i, line) in lines.dropFirst(expectsHeader ? 1 : 0).enumerated() {
            try Task.checkCancellation()
            let cells = try text(line).split(separator: "\t", omittingEmptySubsequences: false)
            guard cells.count == 7, HTTPMetric.methods.contains(String(cells[2])) else { throw DiagnosticError.invalidRow }
            let instant = try number(cells[0], 0...253402300799999)
            let status = try number(cells[3], 100...599)
            let elapsed = try number(cells[4], 0...86400000)
            let rx = try number(cells[5], 0...Int.max)
            let tx = try number(cells[6], 0...Int.max)
            guard let host = try scope.approved(String(cells[1])) else { excluded += 1; continue }
            rows.append(HTTPMetric(id: firstID + i, time: Date(timeIntervalSince1970: Double(instant) / 1000),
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

struct DiagnosticTotals {
    var clientErrors = 0, serverErrors = 0
    var received: UInt128 = 0, sent: UInt128 = 0
    let averageMS: Double?

    init(_ rows: [HTTPMetric]) {
        var elapsed = 0
        for row in rows {
            if row.status >= 500 { serverErrors += 1 }
            else if row.status >= 400 { clientErrors += 1 }
            elapsed += row.durationMS
            received += UInt128(row.received)
            sent += UInt128(row.sent)
        }
        averageMS = rows.isEmpty ? nil : Double(elapsed) / Double(rows.count)
    }
}

// Only newline-terminated records are committed. IDs are file-relative, even
// when an excluded record or a rolling-window eviction leaves a gap.
struct DiagnosticTail {
    private var pending = Data()
    private var consumed = 0
    private var rows = [HTTPMetric]()
    private var excluded = 0
    private var hasHeader = false
    private let scope: DiagnosticScope
    init(scope: DiagnosticScope) { self.scope = scope }

    mutating func append(_ bytes: Data) throws -> DiagnosticSnapshot? {
        guard bytes.count <= DiagnosticSnapshot.byteLimit else { throw DiagnosticError.limit }
        var data = pending
        data.append(bytes)
        guard let end = data.lastIndex(of: 10) else {
            guard hasHeader, data.count <= 513 else { throw DiagnosticError.invalidRow }
            pending = data
            return nil
        }
        let remainder = data[(end + 1)...]
        guard remainder.count <= 513 else { throw DiagnosticError.invalidRow }
        let batch = try DiagnosticSnapshot.decode(data[...end], scope: scope, firstID: consumed,
                                                  expectsHeader: !hasHeader)
        pending = Data(remainder)
        hasHeader = true
        consumed += batch.rows.count + batch.excluded
        excluded += batch.excluded
        rows.append(contentsOf: batch.rows)
        if rows.count > DiagnosticSnapshot.rowLimit {
            rows.removeFirst(rows.count - DiagnosticSnapshot.rowLimit)
        }
        return DiagnosticSnapshot(rows: Array(rows.reversed()), excluded: excluded,
                                  hosts: Set(rows.map(\.host)).sorted())
    }
}

// Keep the original descriptor pinned. A path replacement never transfers
// consent. Notifications are coalesced and a quiet file has no polling timer.
private enum DiagnosticFollow {
    static func run(_ url: URL, scope: DiagnosticScope,
                    deliver: @escaping (DiagnosticSnapshot) async -> Void) async throws {
        let file = try DiagnosticSnapshot.openFile(url)
        let fd = file.fileDescriptor
        var identity = stat()
        guard fstat(fd, &identity) == 0 else { throw DiagnosticError.invalidFile }

        let (signals, sink) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let source = DispatchSource.makeFileSystemObjectSource(fileDescriptor: fd,
            eventMask: [.write, .extend, .attrib, .rename, .delete, .revoke], queue: .global(qos: .utility))
        // Read only once the kernel watch is registered. A write in the
        // registration interval must be part of the initial snapshot.
        source.setRegistrationHandler { sink.yield(()) }
        source.setEventHandler {
            if !source.data.intersection([.rename, .delete, .revoke]).isEmpty { sink.finish() }
            else { sink.yield(()) }
        }
        source.setCancelHandler { try? file.close() }
        source.resume()
        defer {
            source.cancel()
            sink.finish()
        }

        var offset: off_t = 0
        var tail = DiagnosticTail(scope: scope)
        for await _ in signals {
            try Task.checkCancellation()
            var current = stat()
            guard lstat(url.path, &current) == 0, current.st_dev == identity.st_dev,
                  current.st_ino == identity.st_ino, current.st_size >= offset else { throw DiagnosticError.changed }
            let count = current.st_size - offset
            guard count <= DiagnosticSnapshot.byteLimit else { throw DiagnosticError.limit }
            if count == 0 {
                if offset == 0 { throw DiagnosticError.invalidRow }
                continue
            }
            guard let bytes = try? file.read(upToCount: Int(count)), bytes.count == count
            else { throw DiagnosticError.changed }
            offset += count
            if let snapshot = try tail.append(bytes) {
                try Task.checkCancellation()
                await deliver(snapshot)
            }
            try await Task.sleep(for: .milliseconds(250))
        }
        try Task.checkCancellation()
        throw DiagnosticError.changed
    }
}

@MainActor
final class DiagnosticSession: ObservableObject {
    @Published private(set) var snapshot: DiagnosticSnapshot?
    @Published private(set) var loading = false
    @Published private(set) var following = false
    @Published private(set) var paused = false
    @Published private(set) var error: DiagnosticError?
    private var latest: DiagnosticSnapshot?
    private var task: Task<Void, Never>?
    private var generation = UUID()

    deinit { task?.cancel() }

    func close() {
        generation = UUID()
        task?.cancel()
        task = nil
        loading = false
        following = false
        paused = false
        snapshot = nil
        latest = nil
        error = nil
    }

    func togglePause() {
        guard following, snapshot != nil else { return }
        paused.toggle()
        if !paused, let latest {
            snapshot = latest
            self.latest = nil
        }
    }

    func load(_ url: URL, scope: DiagnosticScope, follow: Bool = false) {
        close()
        let token = generation
        loading = true
        following = follow
        task = Task.detached(priority: .utility) { [weak self] in
            do {
                if follow {
                    try await DiagnosticFollow.run(url, scope: scope) { [weak self] value in
                        await self?.publish(value, token: token)
                    }
                } else {
                    let value = try DiagnosticSnapshot.read(url, scope: scope)
                    await self?.publish(value, token: token)
                }
            } catch {
                guard !Task.isCancelled else { return }
                await self?.fail(error as? DiagnosticError ?? .invalidFile, token: token)
            }
        }
    }

    private func publish(_ value: DiagnosticSnapshot, token: UUID) {
        guard token == generation else { return }
        if loading { loading = false }
        if !following { task = nil }
        if paused { latest = value }
        else { snapshot = value }
    }

    private func fail(_ issue: DiagnosticError, token: UUID) {
        guard token == generation else { return }
        close()
        error = issue
    }
}
