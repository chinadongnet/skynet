import Foundation
import Security
import Darwin

enum Identity {
    static let unknown = "来源未知"

    // PID is for display only on extension flows. The kernel checks the process
    // generation in the audit token, so a recycled PID cannot supply a path.
    static func executable(_ data: Data) -> Result<String, POSIXError> {
        guard data.count == MemoryLayout<audit_token_t>.size else { return .failure(POSIXError(.EINVAL)) }
        var token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
        var bytes = [CChar](repeating: 0, count: 4096)
        let n = proc_pidpath_audittoken(&token, &bytes, UInt32(bytes.count))
        guard n > 0 else { return .failure(POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)) }
        let path = String(cString: bytes)
        guard path.hasPrefix("/"), path != "/" else { return .failure(POSIXError(.EINVAL)) }
        return .success(path)
    }

    static func describe(_ error: POSIXError) -> String {
        switch error.code {
        case .ESRCH, .ENOENT: return "进程已退出或不可用"
        case .EACCES, .EPERM: return "无权读取进程路径"
        default: return "路径查询失败（\(error.code.rawValue)）"
        }
    }

    // A bundle identifier supplements the path for display only. Read the
    // adjacent app's metadata only for a conventional app executable.
    static func bundleIdentifier(_ path: String) -> String? {
        let macOS = URL(fileURLWithPath: path).deletingLastPathComponent()
        let contents = macOS.deletingLastPathComponent()
        let app = contents.deletingLastPathComponent()
        guard macOS.lastPathComponent == "MacOS", contents.lastPathComponent == "Contents",
              app.pathExtension == "app", let bundle = Bundle(url: app),
              bundle.executableURL?.path == path else { return nil }
        return bundle.bundleIdentifier
    }

    static func resolve(pid: Int32, token: Data? = nil, fallback: String = unknown) -> AppID {
        var result = AppID(name: fallback, pid: pid, source: token == nil ? "snapshot" : "unknown")
        if let token, token.count != MemoryLayout<audit_token_t>.size {
            result.issue = "审计令牌长度无效"
            return result
        }
        func failed(_ step: String, _ status: OSStatus) -> AppID {
            result.issue = "\(step)（\(status)）"
            if let token, result.path.isEmpty {
                switch executable(token) {
                case .success(let path):
                    result.setPath(path, source: "tokenPath")
                case .failure(let error): result.issue = "\(describe(error)) · \(step)（\(status)）"
                }
            }
            return result
        }
        var code: SecCode?
        let attributes: [String: Any] = token.map { [kSecGuestAttributeAudit as String: $0] }
            ?? [kSecGuestAttributePid as String: NSNumber(value: pid)]
        var status = SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code)
        guard status == errSecSuccess, let code else { return failed("进程查询失败", status) }
        var file: SecStaticCode?
        status = SecCodeCopyStaticCode(code, [], &file)
        guard status == errSecSuccess, let file else { return failed("静态代码不可用", status) }
        var info: CFDictionary?
        status = SecCodeCopySigningInformation(file, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        guard status == errSecSuccess, let values = info as? [String: Any] else {
            return failed("签名信息不可用", status)
        }
        if let url = values[kSecCodeInfoMainExecutable as String] as? URL, url.isFileURL {
            result.setPath(url.path, source: "executable")
        }
        guard let identifier = values[kSecCodeInfoIdentifier as String] as? String, !identifier.isEmpty else {
            return failed("缺少签名标识", errSecCSUnsigned)
        }
        status = SecCodeCheckValidity(code, [], nil)
        guard status == errSecSuccess else {
            result.signature = "未通过验证 · 声明标识 \(identifier)"
            return failed("签名验证失败", status)
        }
        if result.path.isEmpty {
            result.name = identifier
            result.source = "signingID"
        }
        if let team = values[kSecCodeInfoTeamIdentifier as String] as? String,
           let certificates = values[kSecCodeInfoCertificates as String] as? [SecCertificate],
           !certificates.isEmpty {
            var anchor: SecRequirement?
            if SecRequirementCreateWithString("anchor apple generic" as CFString, [], &anchor) == errSecSuccess,
               let anchor, SecCodeCheckValidity(code, [], anchor) == errSecSuccess {
                result.signature = "\(team) · \(identifier)"
                result.key = "team:\(team):\(identifier)"
                return result
            }
        }
        if let hash = values[kSecCodeInfoUnique as String] as? Data, !hash.isEmpty {
            let hex = hash.map { String(format: "%02x", $0) }.joined()
            result.key = "cdhash:\(hex)"
            result.signature = "\(identifier) · CDHash \(hex.prefix(12))"
        }
        return result
    }
}

// Successful lookups are reusable only for this exact audit token. Rate-limit
// failures briefly, then retry on the next flow, never sleep in handleNewFlow.
final class IdentityCache {
    private final class Entry: NSObject {
        let app: AppID
        let expiry: TimeInterval
        init(_ app: AppID, now: TimeInterval) {
            self.app = app
            expiry = now + (app.key.isEmpty ? 1 : 60)
        }
    }
    private let entries = NSCache<NSData, Entry>()
    init() { entries.countLimit = 1024 }
    func resolve(_ token: Data, now: TimeInterval, lookup: () -> AppID) -> AppID {
        let key = token as NSData
        if let hit = entries.object(forKey: key), now < hit.expiry { return hit.app }
        let app = lookup()
        entries.setObject(Entry(app, now: now), forKey: key)
        return app
    }
}

// Display-only second chance in the host, which can have different process
// visibility. Keep the extension's identity key and policy decision untouched.
final class HostAttribution {
    private final class Display: NSObject {
        let path: String
        let bundleID: String?
        init(_ path: String) {
            self.path = path
            bundleID = Identity.bundleIdentifier(path)
        }
    }
    private let paths = NSCache<NSData, Display>()
    private let metadata = NSCache<NSString, Display>()
    init() {
        paths.countLimit = 1024
        metadata.countLimit = 512
    }

    func enrich(_ batch: inout Batch,
                lookup: (Data) -> Result<String, POSIXError> = Identity.executable) {
        let tokens = batch.unresolved ?? [:]
        batch.unresolved = nil
        var missed = Set<Data>()
        for index in batch.flows.indices {
            let flow = batch.flows[index]
            if flow.app.source == "tokenPath" {
                let path = flow.app.path as NSString
                let info = metadata.object(forKey: path) ?? Display(flow.app.path)
                metadata.setObject(info, forKey: path)
                batch.flows[index].app.bundleID = info.bundleID
                continue
            }
            guard flow.app.source == "unknown", flow.app.key.isEmpty,
                  let data = tokens[flow.id], data.count == MemoryLayout<audit_token_t>.size,
                  !missed.contains(data) else { continue }
            let display: Display
            if let cached = paths.object(forKey: data as NSData) {
                display = cached
            } else {
                guard case .success(let value) = lookup(data) else {
                    missed.insert(data)
                    continue
                }
                display = Display(value)
                paths.setObject(display, forKey: data as NSData)
            }
            batch.flows[index].app.setPath(display.path, source: "hostPath")
            batch.flows[index].app.bundleID = display.bundleID
        }
    }
}
