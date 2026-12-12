import Foundation

struct Snapshot {
    var flows: [Flow]
    var failure: String?
}

// lsof uses one tagged field per line. Only sockets with a concrete peer are useful here.
struct Observer {
    private var previous = [String: Flow]()
    private var identities = [String: AppID]()
    private var sampleNumber = 0

    static func peer(_ value: String) -> (String, Int)? {
        let pair = value.components(separatedBy: "->")
        guard pair.count == 2, let colon = pair[1].lastIndex(of: ":"),
              let port = Int(pair[1][pair[1].index(after: colon)...]), (1...65535).contains(port) else { return nil }
        let host = pair[1][..<colon].trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let plain = String(host.prefix { $0 != "%" })
        guard Prefix.address(plain) != nil else { return nil }
        return (plain, port)
    }

    mutating func parse(_ text: String, resolve: (Int32, String) -> AppID) -> [Flow] {
        sampleNumber += 1
        if sampleNumber % 10 == 0 { identities.removeAll() }
        var current = [String: Flow](), seen = Set<String>()
        var pid: Int32 = 0, name = "", fd = "", proto = "", socket = "", state = ""
        func record() {
            guard pid > 0, !fd.isEmpty, proto == "UDP" || (proto == "TCP" && state == "ESTABLISHED"),
                  let (ip, port) = Self.peer(socket) else { return }
            let process = "\(pid)|\(name)"
            seen.insert(process)
            let key = "\(process)|\(fd)|\(proto)|\(socket)"
            let app = identities[process] ?? resolve(pid, name)
            identities[process] = app
            var flow = previous[key] ?? Flow(app: app, transport: proto, ip: ip, port: port)
            flow.app = app
            current[key] = flow
        }
        for line in text.split(separator: "\n") {
            let value = String(line.dropFirst())
            switch line.first {
            case "p", "f":
                record()
                proto = ""; socket = ""; state = ""; fd = ""
                if line.first == "p" { pid = Int32(value) ?? 0; name = "" } else { fd = value }
            case "c": name = value
            case "P": proto = value
            case "n": socket = value
            case "T" where value.hasPrefix("ST="): state = String(value.dropFirst(3))
            default: break
            }
        }
        record()
        identities = identities.filter { seen.contains($0.key) }
        previous = current
        return Array(current.values)
    }

    mutating func sample() -> Snapshot {
        let proc = Process(), pipe = Pipe()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        proc.arguments = ["-nP", "-iTCP", "-iUDP", "-FpcnPT"]
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
            let output = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            guard proc.terminationStatus == 0 || !output.isEmpty else {
                return Snapshot(flows: [], failure: "没有可见连接或系统限制了 lsof 访问")
            }
            return Snapshot(flows: parse(String(decoding: output, as: UTF8.self)) {
                Identity.resolve(pid: $0, fallback: $1)
            })
        } catch { return Snapshot(flows: [], failure: error.localizedDescription) }
    }
}
