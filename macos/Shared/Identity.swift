import Foundation
import Security

enum Identity {
    static func resolve(pid: Int32, token: Data? = nil, fallback: String = "来源未知") -> AppID {
        var code: SecCode?
        let attributes: [String: Any] = token.map { [kSecGuestAttributeAudit as String: $0] }
            ?? [kSecGuestAttributePid as String: NSNumber(value: pid)]
        var result = AppID(name: fallback)
        guard SecCodeCopyGuestWithAttributes(nil, attributes as CFDictionary, [], &code) == errSecSuccess,
              let code else { return result }
        var info: CFDictionary?
        var file: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file,
              SecCodeCopySigningInformation(file, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let values = info as? [String: Any] else { return result }
        if let url = values[kSecCodeInfoMainExecutable as String] as? URL {
            result.name = url.lastPathComponent
            result.path = url.path
        }
        guard let identifier = values[kSecCodeInfoIdentifier as String] as? String else { return result }
        let status = SecCodeCheckValidity(code, [], nil)
        guard status == errSecSuccess else {
            result.signature = "未通过验证（\(status)） · 声明标识 \(identifier)"
            return result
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
