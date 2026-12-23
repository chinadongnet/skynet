import SwiftUI
import Combine
import ServiceManagement

private final class Worker {
    let queue = DispatchQueue(label: "dev.skynet.storage", qos: .utility)
    let directory: URL
    init(directory: URL) { self.directory = directory }
    var observer = Observer()
    var history: History?
    var buffer = HistoryBuffer()
    func commit() throws {
        guard !buffer.pending.isEmpty else { return }
        let db = try database()
        try buffer.drain { try db.record($0) }
    }
    var dataset: [TrafficEntry]?
    var activeStarts = [UUID: Date]()
    var asOf = Date()
    func database() throws -> History {
        if let history { return history }
        let dir = directory
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true,
                                               attributes: [.posixPermissions: 0o700])
        let db = try History(dir.appendingPathComponent("connections.sqlite").path)
        history = db
        return db
    }
}

// Separate subscribers: changes to byte counters must not invalidate the
// entire scene, menu, history, charts, settings, or rule editor.
final class LiveCount: ObservableObject {
    @Published var value = 0
}

final class LiveFeed: ObservableObject {
    let count = LiveCount()
    let objectWillChange = ObservableObjectPublisher()
    private var visible = false
    private var dirty = false
    private var order: [UUID]?
    private var cached: [Flow]?
    private(set) var active = [UUID: Flow]()
    let bytesChanged = PassthroughSubject<Void, Never>()
    private var classifications = [UUID: (scope: DomainScope, direct: Bool)]()

    func domains(for rows: [Flow]) -> DomainCounts {
        var result = DomainCounts()
        for flow in rows where flow.trialID == nil {
            let info: (scope: DomainScope, direct: Bool)
            if let cached = classifications[flow.id] {
                info = cached
            } else {
                info = (flow.domainScope, flow.namedHost != nil)
                classifications[flow.id] = info
            }
            result.add(flow, scope: info.scope, hasDirect: info.direct)
        }
        return result
    }

    var rows: [Flow] {
        if let cached { return cached }
        let result: [Flow]
        if let order {
            result = order.compactMap { active[$0] }
        } else {
            result = active.values.sorted(by: History.newer)
            order = result.map(\.id)
        }
        cached = result
        return result
    }

    func setVisible(_ value: Bool) {
        visible = value
        if visible && dirty {
            dirty = false
            objectWillChange.send()
        }
    }

    func apply(_ flows: [Flow], snapshot: Bool) {
        var changed = false, refreshTable = false
        if snapshot {
            var next = [UUID: Flow]()
            for row in flows { next[row.id] = row.closed ? nil : row }
            guard next != active else { return }
            classifications.removeAll(keepingCapacity: true)
            active = next
            order = nil
            refreshTable = true
        } else {
            for row in flows {
                let old = active[row.id]
                let next = row.closed ? nil : row
                guard old != next else { continue }
                if old?.start != next?.start { order = nil }
                // Comparing all remaining fields keeps any new metadata visible.
                var previous = old
                previous?.received = row.received
                previous?.sent = row.sent
                if previous != next {
                    classifications[row.id] = nil
                    refreshTable = true
                }
                active[row.id] = next
                changed = true
            }
            guard changed else { return }
        }
        cached = nil
        if count.value != active.count { count.value = active.count }
        if !visible { dirty = true }
        else if refreshTable { objectWillChange.send() }
        else { bytesChanged.send() }
    }
}

final class Monitor: ObservableObject {
    let feed = LiveFeed()
    var live: [Flow] { feed.rows }
    @Published var report = TrafficReport()
    @Published var criteria = TrafficQuery() {
        didSet { if criteria != oldValue { query() } }
    }
    @Published var pageIndex = 0
    @Published var querying = false
    @Published var exporting = false
    @Published var storageBusy = false
    @Published var retention: HistoryRetention?
    @Published var archiveName: String?
    @Published var storageIssue = ""
    @Published private var capture = CaptureState()
    private var subscriptions = [NSObjectProtocol]()
    private var termination: NSObjectProtocol?
    var history: [Flow] { report.page(pageIndex) }
    @Published var policy = Policy()
    @Published private(set) var source = CaptureSource.checking
    var configured: Bool { source == .system }
    @Published var online = false
    @Published var confirmed = false
    @Published var preferenceIssue = ""
    @Published var connectionIssue = ""
    @Published var notice = ""
    @Published var error = ""
    @Published var lost = 0
    @Published var login = SMAppService.mainApp.status == .enabled
    @Published var pending = [Flow]()
    @Published var selectedPage: Page? = .live
    @Published var search = ""
    @Published var draft: Rule?
    let filter: SystemFilter
    private let worker: Worker
    private var timer: Timer?
    private var panel: NSPanel?
    private var answers = [UUID: Bool]()
    private var queryVersion = 0
    private var sampling = false
    private var tick = 0
    private var generation = 0
    private var nextStorage: [UUID: Flow] = [:]
    private let ruleStore: RuleStore
    @Published var ruleError = ""
    @Published var importPreview: RulePreview?
    @Published var rulesReadable = true
    @Published var trialStatus = ""
    private var trial: Acceptance?
    var testing: Bool { trial != nil }
    func startTrial() {
        guard online, !confirmed, !policy.enabled, !testing, pending.isEmpty else { return }
        trial = Acceptance()
        trialStatus = "等待扩展确认隔离范围"
    }
    func stopTrial(_ reason: String) {
        guard let trial else { return }
        if !trial.finished { trial.stop(reason) }
        self.trial = nil
        answers.removeAll()
        trialStatus = trial.status
    }
    var status: String {
        if capture.paused { return "已暂停采样" }
        if testing { return "隔离验收" }
        if source == .checking { return "正在读取过滤配置" }
        if source == .local { return "本地观察" }
        if !online { return "扩展未连接" }
        return confirmed ? "规则与询问" : "扩展观察"
    }

    init(directory: URL = URL.applicationSupportDirectory.appendingPathComponent("Skynet"),
         defaults: UserDefaults = .standard, filter: SystemFilter = SystemFilter()) {
        self.filter = filter
        worker = Worker(directory: directory)
        ruleStore = RuleStore(directory: directory, defaults: defaults)
        do { policy = try ruleStore.load() }
        catch {
            rulesReadable = false
            self.error = "本地规则无法读取。请从有效的备份恢复，原数据尚未覆盖。"
        }
        filter.preferenceIssue = { [weak self] in
            if self?.preferenceIssue != $0 { self?.preferenceIssue = $0 }
        }
        filter.diagnostic = { [weak self] in
            if self?.connectionIssue != $0 { self?.connectionIssue = $0 }
        }
        filter.message = { [weak self] in
            if self?.notice != $0 { self?.notice = $0 }
        }
        filter.sourceChanged = { [weak self] value in
            guard let self, self.source != value else { return }
            self.generation += 1
            self.source = value
            self.filter.disconnect()
            self.reset()
            self.worker.queue.async { [worker = self.worker] in worker.observer = Observer() }
            self.pulse(immediate: true)
        }
        watchSession()
        flush(maintenance: true)
        filter.load()
        let t = Timer(timeInterval: 0.5, repeats: true) { [weak self] _ in self?.pulse() }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }
    private func watchSession() {
        let center = NSWorkspace.shared.notificationCenter
        let events: [(Notification.Name, CaptureState.Event)] = [
            (NSWorkspace.willSleepNotification, .sleep), (NSWorkspace.didWakeNotification, .wake),
            (NSWorkspace.sessionDidResignActiveNotification, .resign),
            (NSWorkspace.sessionDidBecomeActiveNotification, .activate)
        ]
        for (name, event) in events {
            subscriptions.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                guard let self, self.capture.transition(event) else { return }
                self.generation += 1
                self.filter.disconnect()
                self.reset()
                self.flush(maintenance: true)
                self.worker.queue.async { [worker = self.worker] in worker.observer = Observer() }
                if !self.capture.paused {
                    self.filter.load(recheck: true)
                    self.pulse(immediate: true)
                }
            })
        }
        termination = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification,
                                                              object: nil, queue: .main) { [weak self] _ in
            guard let self else { return }
            self.timer?.invalidate()
            self.flush()
            let done = DispatchSemaphore(value: 0)
            self.worker.queue.async { done.signal() }
            _ = done.wait(timeout: .now() + 2)
        }
    }
    deinit {
        for token in subscriptions { NSWorkspace.shared.notificationCenter.removeObserver(token) }
        if let termination { NotificationCenter.default.removeObserver(termination) }
        timer?.invalidate()
    }
    func reconnect() {
        guard configured, !online else { return }
        filter.disconnect()
        reset()
        filter.load()
        pulse()
    }
    private func reset() {
        stopTrial("连接中断，已停止")
        if online { online = false }
        if confirmed { confirmed = false }
        if policy.enabled { policy.enabled = false }
        answers.removeAll()
        feed.apply([], snapshot: true)
        if !pending.isEmpty { pending = [] }
        panel?.orderOut(nil)
    }
    private func pulse(immediate: Bool = false) {
        guard !capture.paused else { return }
        tick += 1
        if tick % 4 == 0 { flush(maintenance: tick % 120 == 0) }
        if configured {
            let sent = answers
            filter.poll(policy: trial?.policy ?? policy, answers: sent) { [weak self] batch, refresh in
                guard let self else { return }
                guard let batch else { self.reset(); return }
                for id in sent.keys { self.answers[id] = nil }
                if !self.online { self.online = true }
                let enabled = batch.enabled && batch.trialID == nil
                if self.confirmed != enabled { self.confirmed = enabled }
                if let run = self.trial {
                    run.process(batch, answers: &self.answers)
                    if run.finished { self.stopTrial("") }
                    else if run.status != self.trialStatus { self.trialStatus = run.status }
                }
                if self.notice == "已配置，等待扩展连接" { self.notice = "" }
                if batch.lost > 0 { self.lost += batch.lost }
                for flow in batch.flows where flow.needsDelivery(after: self.feed.active[flow.id]) {
                    self.nextStorage[flow.id] = flow
                }
                self.feed.apply(batch.flows, snapshot: refresh)
                // Decisions remain independent of table visibility and ordering.
                if refresh || !sent.isEmpty || !self.pending.isEmpty ||
                    batch.flows.contains(where: { $0.outcome == .ask }) {
                    self.prompts()
                }
            }
        } else if source == .local && !sampling && (immediate || tick % 4 == 0) {
            sampling = true
            let epoch = generation
            worker.queue.async { [worker] in
                let sample = worker.observer.sample()
                DispatchQueue.main.async {
                    self.sampling = false
                    guard self.generation == epoch, self.source == .local, !self.capture.paused else { return }
                    if let issue = sample.failure {
                        if self.notice != issue { self.notice = issue }
                    } else if self.notice.hasPrefix("没有可见连接") { self.notice = "" }
                    for flow in sample.flows where self.feed.active[flow.id] == nil {
                        self.nextStorage[flow.id] = flow
                    }
                    self.feed.apply(sample.flows, snapshot: true)
                    self.flush()
                }
            }
        }
    }
    private func prompts() {
        let next = feed.active.values.filter { $0.trialID == nil && $0.outcome == .ask && answers[$0.id] == nil }
            .sorted { ($0.deadline ?? .distantFuture) < ($1.deadline ?? .distantFuture) }
        guard next != pending else { return }
        pending = next
        if pending.isEmpty { panel?.orderOut(nil); return }
        if panel == nil {
            let window = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 470, height: 310),
                                 styleMask: [.titled], backing: .buffered, defer: false)
            window.title = "Skynet · 连接请求"
            window.contentViewController = NSHostingController(rootView: PromptView(model: self))
            window.level = .floating
            window.isReleasedWhenClosed = false
            window.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
            window.center()
            panel = window
        }
        if panel?.isVisible != true { panel?.orderFrontRegardless() }
    }
    func answer(_ flow: Flow, allow: Bool, remember: Bool) {
        guard flow.outcome == .ask, let deadline = flow.deadline, deadline > Date() else { return }
        guard online, policy.enabled, pending.contains(where: { $0.id == flow.id }) else { return }
        if remember {
            guard !flow.app.key.isEmpty else { return }
            guard change(.insert(Rule(appKey: flow.app.key, appName: flow.app.name, allow: allow))) else {
                return
            }
        }
        answers[flow.id] = allow
        prompts()
        pulse()
    }
    @discardableResult
    func change(_ change: RuleChange) -> Bool {
        do {
            if !rulesReadable {
                guard case .replace = change else { throw RuleProblem.file }
            }
            var next = policy
            next.rules = try change.applying(to: policy.rules)
            try ruleStore.save(next)
            policy = next
            rulesReadable = true
            ruleError = ""
            return true
        } catch {
            ruleError = error.localizedDescription
            return false
        }
    }
    func setOffline(_ value: OfflineMode) {
        guard rulesReadable else { return }
        var next = policy
        next.offline = value
        do {
            try ruleStore.save(next)
            policy = next
            ruleError = ""
        } catch { ruleError = error.localizedDescription }
    }
    private func flush(maintenance: Bool = false) {
        let rows = Array(nextStorage.values)
        nextStorage.removeAll(keepingCapacity: true)
        worker.queue.async { [worker] in
            let dropped = worker.buffer.stage(rows)
            if dropped > 0 { DispatchQueue.main.async { self.lost += dropped } }
            guard maintenance || !worker.buffer.pending.isEmpty else { return }
            do {
                let db = try worker.database()
                try worker.commit()
                if maintenance && rows.isEmpty { try db.expire() }
                let saved = db.retention
                DispatchQueue.main.async {
                    if self.retention != saved { self.retention = saved }
                    if !self.storageIssue.isEmpty { self.storageIssue = "" }
                }
            } catch {
                let count = worker.buffer.pending.count
                DispatchQueue.main.async {
                    self.storageIssue = "历史存储暂不可用，待写 \(count) 条，将自动重试。\(error.localizedDescription)"
                }
            }
        }
    }

    func applyRetention(_ value: HistoryRetention) {
        guard !storageBusy, retention != nil, value != retention else { return }
        storageBusy = true
        flush()
        worker.queue.async { [worker] in
            do {
                try worker.database().setRetention(value)
                DispatchQueue.main.async {
                    self.retention = value
                    self.storageBusy = false
                    if self.selectedPage?.usesReport == true && self.archiveName == nil { self.query(reload: true) }
                }
            } catch {
                DispatchQueue.main.async { self.storageBusy = false; self.error = error.localizedDescription }
            }
        }
    }

    func saveArchive(_ url: URL) {
        guard !storageBusy else { return }
        storageBusy = true
        flush()
        worker.queue.async { [worker] in
            do {
                try worker.commit()
                let db = try worker.database()
                try db.expire()
                let flows = try db.find("", limit: History.limit)
                try HistoryArchive(savedAt: Date(), flows: flows).save(url)
                DispatchQueue.main.async {
                    self.storageBusy = false
                    self.notice = "已归档 \(flows.count) 条连接，当前历史保持不变。"
                }
            } catch {
                DispatchQueue.main.async { self.storageBusy = false; self.error = error.localizedDescription }
            }
        }
    }

    func openArchive(_ url: URL) {
        guard !storageBusy else { return }
        storageBusy = true
        DispatchQueue.global(qos: .utility).async {
            do {
                let snapshot = try HistoryArchive.open(url)
                let entries = snapshot.flows.map(TrafficEntry.init)
                DispatchQueue.main.async {
                    self.storageBusy = false
                    guard self.selectedPage == .settings else { return }
                    self.releaseReport()
                    self.archiveName = url.lastPathComponent
                    self.worker.queue.async { [worker = self.worker] in
                        worker.dataset = entries
                        worker.activeStarts = [:]
                        worker.asOf = snapshot.savedAt
                    }
                    self.criteria = TrafficQuery()
                    self.selectedPage = .history
                }
            } catch {
                DispatchQueue.main.async { self.storageBusy = false; self.error = error.localizedDescription }
            }
        }
    }

    func closeArchive() {
        releaseReport()
        criteria = TrafficQuery()
        query(reload: true)
    }
    // Hold a stable snapshot across pages, drill-downs and exports. Reads and aggregation
    // stay on the storage queue. Ignore stale search responses after filter changes.
    func query(reload: Bool = false) {
        queryVersion += 1
        let version = queryVersion, filter = criteria
        pageIndex = 0
        querying = true
        let archived = archiveName != nil
        if reload && !archived {
            flush()
            worker.queue.async { [worker] in worker.dataset = nil }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + (reload ? 0 : 0.2)) {
            guard self.queryVersion == version else { return }
            // Only the initial load samples the feed. Preserve the result across
            // filtering, pagination and export, and never attach it to an archive.
            let active = !archived && self.configured && self.online ? self.feed.active : [:]
            let sampledAt = Date()
            self.worker.queue.async { [worker = self.worker] in
                do {
                    if worker.dataset == nil {
                        guard !archived else { throw CocoaError(.fileReadCorruptFile) }
                        let db = try worker.database()
                        try db.expire()
                        worker.dataset = try db.mapRows("", limit: History.limit, transform: TrafficEntry.init)
                        worker.asOf = sampledAt
                        worker.activeStarts = active.mapValues(\.start)
                    }
                    let result = TrafficReport(worker.dataset ?? [], query: filter, now: worker.asOf,
                                               activeStarts: worker.activeStarts)
                    DispatchQueue.main.async {
                        guard self.queryVersion == version else { return }
                        self.report = result
                        self.pageIndex = 0
                        self.querying = false
                    }
                } catch {
                    DispatchQueue.main.async {
                        guard self.queryVersion == version else { return }
                        self.report = TrafficReport()
                        self.querying = false
                        self.error = error.localizedDescription
                    }
                }
            }
        }
    }

    func releaseReport() {
        archiveName = nil
        queryVersion += 1
        querying = false
        report = TrafficReport()
        worker.queue.async { [worker] in
            worker.dataset = nil
            worker.activeStarts = [:]
        }
    }

    func exportReport(to url: URL, summary: Bool) {
        guard !querying, !exporting, report.total.count > 0 else { return }
        let snapshot = report
        exporting = true
        DispatchQueue.global(qos: .utility).async {
            do {
                try snapshot.csv(summary: summary).write(to: url, options: .atomic)
                DispatchQueue.main.async {
                    self.exporting = false
                    self.notice = summary ? "已导出 \(snapshot.groups.count) 个分组" : "已导出 \(snapshot.total.count) 条连接"
                }
            } catch {
                DispatchQueue.main.async { self.exporting = false; self.error = error.localizedDescription }
            }
        }
    }

    func clearHistory() {
        guard archiveName == nil, !storageBusy else { return }
        flush()
        releaseReport()
        pageIndex = 0
        worker.queue.async {
            do {
                try self.worker.database().clear()
                self.worker.buffer = HistoryBuffer()
                DispatchQueue.main.async { self.storageIssue = "" }
            }
            catch { DispatchQueue.main.async { self.error = error.localizedDescription } }
        }
    }
    func toggleLogin() {
        do {
            let service = SMAppService.mainApp
            if service.status == .enabled { try service.unregister() } else { try service.register() }
            login = service.status == .enabled
            if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
        } catch { self.error = error.localizedDescription }
    }
}
