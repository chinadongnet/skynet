import Foundation
import NetworkExtension
import SystemExtensions

final class SystemFilter: NSObject, OSSystemExtensionRequestDelegate {
    var message: (String) -> Void = { _ in }
    var configured: (Bool) -> Void = { _ in }
    private var request: OSSystemExtensionRequest?
    private var removing = false
    private var client: NSXPCConnection?
    private let attribution = HostAttribution()
    private var flight: UUID?
    private var needsSnapshot = true
    var available: Bool { !Config.team.isEmpty }

    func load() {
        guard available else { return }
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            DispatchQueue.main.async {
                if let error { self.message(error.localizedDescription); return }
                self.configured(manager.isEnabled)
            }
        }
    }
    func activate() {
        guard available, request == nil else { return }
        submit(false)
    }
    func disable(remove: Bool = false) {
        guard available, request == nil else { return }
        configure(false, remove: remove)
    }
    private func submit(_ remove: Bool) {
        removing = remove
        let op = remove
            ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: Config.ext, queue: .main)
            : OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: Config.ext, queue: .main)
        request = op
        op.delegate = self
        message("正在等待系统授权…")
        OSSystemExtensionManager.shared.submitRequest(op)
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        message("请在系统设置的「登录项与扩展」中批准 Skynet 网络扩展。")
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension existing: OSSystemExtensionProperties,
                 withExtension ext: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .replace
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        self.request = nil
        message(error.localizedDescription)
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        self.request = nil
        guard result == .completed else { message("重启 Mac 后完成变更"); return }
        if removing { message("系统扩展已卸载") } else { configure(true) }
    }

    private func configure(_ enable: Bool, remove: Bool = false) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            DispatchQueue.main.async {
                if let error { self.message(error.localizedDescription); return }
                if enable {
                    let config = NEFilterProviderConfiguration()
                    config.filterSockets = true
                    config.filterPackets = false
                    config.filterDataProviderBundleIdentifier = Config.ext
                    manager.providerConfiguration = config
                    manager.localizedDescription = "Skynet 应用防火墙"
                }
                manager.isEnabled = enable
                let done: (Error?) -> Void = { error in
                    DispatchQueue.main.async {
                        if let error { self.message(error.localizedDescription); return }
                        self.configured(enable)
                        self.message(enable ? "已配置，等待扩展连接" : "系统过滤已关闭")
                        if remove { self.submit(true) }
                    }
                }
                if remove && manager.providerConfiguration == nil { done(nil) }
                else if remove { manager.removeFromPreferences(completionHandler: done) }
                else { manager.saveToPreferences(completionHandler: done) }
            }
        }
    }

    func disconnect() {
        flight = nil
        needsSnapshot = true
        client?.invalidate()
        client = nil
    }
    func poll(policy: Policy, answers: [UUID: Bool], receive: @escaping (Batch?, Bool) -> Void) {
        guard flight == nil else { return }
        if client == nil {
            let connection = NSXPCConnection(machServiceName: Config.service, options: .privileged)
            connection.setCodeSigningRequirement(Config.requirement(Config.ext))
            connection.remoteObjectInterface = NSXPCInterface(with: FilterChannel.self)
            connection.resume()
            client = connection
        }
        let snapshot = needsSnapshot
        let request = Request(policy: policy, decisions: answers, refresh: snapshot)
        guard let data = try? JSONEncoder().encode(request) else { return }
        let id = UUID()
        flight = id
        let finish: (Data?) -> Void = { response in
            // Decode and look up paths on the XPC reply queue, off the UI thread.
            let result = response.flatMap { data -> Batch? in
                guard var batch = try? JSONDecoder().decode(Batch.self, from: data) else { return nil }
                self.attribution.enrich(&batch)
                return batch
            }
            DispatchQueue.main.async {
                guard self.flight == id else { return }
                self.flight = nil
                guard let batch = result else {
                    self.disconnect()
                    receive(nil, false)
                    return
                }
                self.needsSnapshot = false
                receive(batch, batch.snapshot)
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { finish(nil) }
        let api = client?.remoteObjectProxyWithErrorHandler { _ in finish(nil) } as? FilterChannel
        api?.exchange(data) { finish($0) }
    }
}
