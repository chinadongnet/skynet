import Foundation
import NetworkExtension
import SystemExtensions
import AppKit

class SystemFilter: NSObject, OSSystemExtensionRequestDelegate {
    var message: (String) -> Void = { _ in }
    var sourceChanged: (CaptureSource) -> Void = { _ in }
    private var source = CaptureSource.checking {
        didSet { if source != oldValue { sourceChanged(source) } }
    }
    private var request: OSSystemExtensionRequest?
    private var inspection: OSSystemExtensionRequest?
    private var finding = ""
    private var removing = false
    private var client: NSXPCConnection?
    private var heartbeat: ObservationHeartbeat?
    private let attribution = HostAttribution()
    var preferenceIssue: (String) -> Void = { _ in }
    var diagnostic: (String) -> Void = { _ in }
    private var recovery = Recovery()
    private var activeRead: UUID?
    private var loading: Bool { activeRead != nil }
    var readTimeout: TimeInterval { 10 }
    private var writing = false
    private var refreshPending = false
    private var retryLoad: DispatchWorkItem?
    private var now: TimeInterval { ProcessInfo.processInfo.systemUptime }

    override init() {
        super.init()
        NotificationCenter.default.addObserver(self, selector: #selector(changed),
            name: .NEFilterConfigurationDidChange, object: nil)
    }

    @objc private func changed(_ notification: Notification) {
        DispatchQueue.main.async { self.load() }
    }

    var available: Bool { !Config.team.isEmpty }

    func readEnabled(_ completion: @escaping (Result<Bool, Error>) -> Void) {
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            if let error { completion(.failure(error)) }
            else { completion(.success(manager.isEnabled)) }
        }
    }

    func load(recheck: Bool = false) {
        guard available else { source = .local; return }
        // A running extension session stays active during a routine preference refresh.
        // A local sample, however, must never outlive a change to its source.
        if recheck || source == .local { source = .checking }
        guard !loading, !writing, request == nil else { refreshPending = true; return }
        retryLoad?.cancel()
        retryLoad = nil
        let id = UUID()
        activeRead = id
        refreshPending = false
        DispatchQueue.main.asyncAfter(deadline: .now() + readTimeout) { [weak self] in
            self?.finishRead(id, .failure(URLError(.timedOut)))
        }
        readEnabled { [weak self] result in
            DispatchQueue.main.async { self?.finishRead(id, result) }
        }
    }

    private func finishRead(_ id: UUID, _ result: Result<Bool, Error>) {
        guard activeRead == id else { return }
        activeRead = nil
        // A notification arrived during this read. Never publish the stale value.
        if refreshPending { load(); return }
        switch result {
        case .failure(let error):
            preferenceIssue("读取过滤配置失败，5 秒后重试 · \(error.localizedDescription)")
            let item = DispatchWorkItem { [weak self] in self?.load() }
            retryLoad = item
            DispatchQueue.main.asyncAfter(deadline: .now() + 5, execute: item)
        case .success(let enabled):
            preferenceIssue("")
            source = enabled ? .system : .local
        }
    }

    func activate() {
        guard available, request == nil, !writing else { return }
        if loading { message("正在读取系统配置，请稍后重试"); return }
        submit(false)
        source = .checking
    }
    func disable(remove: Bool = false) {
        guard available, request == nil, !writing else { return }
        if loading { message("正在读取系统配置，请稍后重试"); return }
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
        if request === inspection { inspection = nil; return }
        guard request === self.request else { return }
        self.request = nil
        message(error.localizedDescription)
        load(recheck: true)
    }
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        if request === inspection { inspection = nil; return }
        guard request === self.request else { return }
        self.request = nil
        guard result == .completed else { message("重启 Mac 后完成变更"); load(); return }
        if removing { message("系统扩展已卸载"); load() } else { configure(true) }
    }

    private func configure(_ enable: Bool, remove: Bool = false, retry: Bool = true) {
        writing = true
        let manager = NEFilterManager.shared()
        manager.loadFromPreferences { error in
            DispatchQueue.main.async {
                if let error {
                    self.writing = false
                    self.message(error.localizedDescription)
                    self.load(recheck: true)
                    return
                }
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
                        self.writing = false
                        if let error = error as NSError? {
                            if retry && error.domain == NEFilterErrorDomain &&
                                error.code == NEFilterManagerError.configurationStale.rawValue {
                                self.configure(enable, remove: remove, retry: false)
                                return
                            }
                            self.message("过滤配置未保存 · \(error.localizedDescription)")
                            self.load(recheck: true)
                            return
                        }
                        self.source = enable ? .system : .local
                        self.message(enable ? "已配置，等待扩展连接" : "系统过滤已关闭")
                        if remove { self.submit(true) } else if self.refreshPending { self.load() }
                    }
                }
                if remove && manager.providerConfiguration == nil { done(nil) }
                else if remove { manager.removeFromPreferences(completionHandler: done) }
                else { manager.saveToPreferences(completionHandler: done) }
            }
        }
    }

    private func inspectExtension() {
        guard inspection == nil else { return }
        let op = OSSystemExtensionRequest.propertiesRequest(forExtensionWithIdentifier: Config.ext, queue: .main)
        inspection = op
        op.delegate = self
        OSSystemExtensionManager.shared.submitRequest(op)
    }

    func request(_ request: OSSystemExtensionRequest, foundProperties properties: [OSSystemExtensionProperties]) {
        guard request === inspection else { return }
        inspection = nil
        guard recovery.failures >= 3 else { return }
        let enabled = properties.filter { $0.isEnabled }
        if properties.contains(where: { $0.isAwaitingUserApproval }) {
            finding = "请在系统设置中批准网络扩展"
        } else if enabled.contains(where: { $0.bundleVersion == Config.build }) {
            finding = "扩展已启用，但服务未响应"
        } else if let old = enabled.first {
            finding = "扩展构建 \(old.bundleVersion)，客户端构建 \(Config.build)，请修复连接"
        } else {
            finding = "未找到已启用的 Skynet 网络扩展"
        }
        diagnostic(finding)
    }

    private func closeClient() {
        heartbeat = nil
        client?.invalidationHandler = nil
        client?.interruptionHandler = nil
        client?.invalidate()
        client = nil
    }

    func disconnect() {
        recovery = Recovery()
        finding = ""
        inspection = nil
        closeClient()
        diagnostic("")
    }

    private func failed(_ id: UUID, reason: String, receive: (Batch?, Bool) -> Void) {
        guard recovery.fail(id, now: now) else { return }
        closeClient()
        receive(nil, false)
        let hint = finding.isEmpty ? "" : " · " + finding
        diagnostic("\(reason) · 自动重连第 \(recovery.failures) 次\(hint)")
        if recovery.shouldReload { load(); inspectExtension() }
    }

    func poll(policy: Policy, answers: [UUID: Bool], receive: @escaping (Batch?, Bool) -> Void) {
        guard request == nil, !writing, let id = recovery.begin(now: now) else { return }
        let snapshot = recovery.needsSnapshot
        if snapshot || policy.enabled || policy.trial != nil { heartbeat = nil }
        let request = Request(policy: snapshot ? Policy() : policy, decisions: snapshot ? [:] : answers,
                              refresh: snapshot)
        guard let data = try? JSONEncoder().encode(request) else {
            failed(id, reason: "策略编码失败", receive: receive)
            return
        }
        if client == nil {
            let connection = NSXPCConnection(machServiceName: Config.service, options: .privileged)
            connection.setCodeSigningRequirement(Config.requirement(Config.ext))
            connection.remoteObjectInterface = NSXPCInterface(with: FilterChannel.self)
            let lost: () -> Void = { [weak self, weak connection] in
                DispatchQueue.main.async {
                    guard let self, let connection, self.client === connection else { return }
                    if let pending = self.recovery.flight {
                        self.failed(pending, reason: "扩展会话中断", receive: receive)
                    } else {
                        self.disconnect()
                        receive(nil, false)
                        self.diagnostic("扩展会话中断 · 等待重新同步")
                    }
                }
            }
            connection.interruptionHandler = lost
            connection.invalidationHandler = lost
            client = connection
            connection.resume()
        }
        let fail: (String) -> Void = { [weak self] reason in
            DispatchQueue.main.async { self?.failed(id, reason: reason, receive: receive) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { fail("扩展响应超时") }
        guard let api = client?.remoteObjectProxyWithErrorHandler({ error in
            fail("XPC 通信失败（\((error as NSError).code)）")
        }) as? FilterChannel else { fail("无法建立扩展会话"); return }
        api.exchange(data) { [weak self] response in
            guard let self else { return }
            guard var batch = try? JSONDecoder().decode(Batch.self, from: response) else {
                fail(response.isEmpty ? "扩展拒绝会话" : "扩展响应格式错误")
                return
            }
            guard batch.build == Config.build else { fail("主程序与扩展版本不一致"); return }
            self.attribution.enrich(&batch)
            let result = batch
            DispatchQueue.main.async {
                guard self.recovery.flight == id else { return }
                guard self.recovery.accept(id, batch: result, expectedBuild: Config.build) else {
                    self.failed(id, reason: "扩展初始快照不完整", receive: receive)
                    return
                }
                if !policy.enabled, policy.trial == nil, !result.enabled, result.trialID == nil,
                   let connection = self.client {
                    if self.heartbeat == nil {
                        self.heartbeat = ObservationHeartbeat { [weak connection] in
                            let proxy = connection?.remoteObjectProxyWithErrorHandler { _ in }
                            (proxy as? FilterChannel)?.keepObservationAlive()
                        }
                    }
                    self.heartbeat?.acknowledged()
                } else { self.heartbeat = nil }
                self.finding = ""
                self.inspection = nil
                self.diagnostic("")
                receive(result, result.snapshot)
            }
        }
    }
}
