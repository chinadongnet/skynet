import SwiftUI
import UniformTypeIdentifiers

// Explicitly use the property wrapper on both the macOS 26 and 27 SDKs.
typealias ViewState<Value> = SwiftUI.State<Value>

@main
struct Skynet: App {
    @StateObject private var model = Monitor()
    var body: some Scene {
        Window("Skynet", id: "main") {
            Dashboard(model: model)
                .frame(minWidth: 980, minHeight: 620)
                .onAppear { NSApp.setActivationPolicy(.regular) }
        }.defaultSize(width: 1180, height: 740)
        MenuBarExtra("Skynet", systemImage: model.confirmed ? "checkmark.shield.fill" : "shield") {
            MenuContent(count: model.feed.count, model: model)
        }
    }
}

struct MenuContent: View {
    @ObservedObject var count: LiveCount
    @ObservedObject var model: Monitor
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("Skynet · \(model.status)")
        Text("\(count.value) 条连接，\(model.pending.count) 条待决定")
        Button("显示主窗口") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
        if model.online && model.rulesReadable && !model.testing { Toggle("规则与询问", isOn: $model.policy.enabled) }
        Divider()
        Button("退出 Skynet") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}

enum Page: String, CaseIterable, Identifiable {
    case live = "实时连接", history = "连接历史", traffic = "流量统计", diagnostics = "HTTPS 分析", rules = "防火墙规则", settings = "设置"
    var id: Self { self }
    var usesReport: Bool { self == .history || self == .traffic }
    var icon: String {
        switch self {
        case .live: "waveform.path.ecg"
        case .history: "clock.arrow.circlepath"
        case .traffic: "chart.bar.xaxis"
        case .diagnostics: "doc.text.magnifyingglass"
        case .rules: "line.3.horizontal.decrease.circle"
        case .settings: "gearshape"
        }
    }
}

// Only the live table subscribes to the high-frequency feed. Track its own
// window so a visible prompt or menu cannot resume a hidden table.
private struct LiveWindow: NSViewRepresentable {
    let feed: LiveFeed

    final class Probe: NSView {
        weak var feed: LiveFeed?
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self, name: NSWindow.didChangeOcclusionStateNotification, object: nil)
            guard let window else { feed?.setVisible(false); return }
            center.addObserver(self, selector: #selector(updateVisibility),
                               name: NSWindow.didChangeOcclusionStateNotification, object: window)
            // Wait for SwiftUI to finish mounting the table before publishing.
            DispatchQueue.main.async { [weak self] in self?.updateVisibility() }
        }
        @objc private func updateVisibility() {
            feed?.setVisible(window?.occlusionState.contains(.visible) == true)
        }
    }
    func makeNSView(context: Context) -> Probe {
        let view = Probe()
        view.feed = feed
        return view
    }
    func updateNSView(_ nsView: Probe, context: Context) {}
}

private struct LiveTable<Content: View>: View {
    @ObservedObject var feed: LiveFeed
    let content: () -> Content
    var body: some View {
        content().background(LiveWindow(feed: feed).frame(width: 0, height: 0))
    }
}

struct Dashboard: View {
    @ObservedObject var model: Monitor
    @ViewState private var clear = false
    @ViewState private var selection: UUID?
    private var flows: [Flow] {
        if model.selectedPage == .history { return model.history }
        return model.search.isEmpty ? model.live : model.live.filter { $0.search.localizedCaseInsensitiveContains(model.search) }
    }
    var body: some View {
        NavigationSplitView {
            List(Page.allCases, selection: $model.selectedPage) { page in
                Label(page.rawValue, systemImage: page.icon).tag(page)
            }
            .navigationSplitViewColumnWidth(min: 170, ideal: 192)
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    Label(model.status, systemImage: model.confirmed ? "shield.fill" : "eye")
                        .foregroundStyle(model.confirmed ? Color.green : .secondary)
                    Text("Skynet 0.2.5  ·  Apple Silicon").font(.caption).foregroundStyle(.secondary)
                }.frame(maxWidth: .infinity, alignment: .leading).padding()
            }
        } detail: {
            VStack(spacing: 0) {
                if !model.error.isEmpty || !model.notice.isEmpty {
                    HStack {
                        Text(model.error.isEmpty ? model.notice : model.error).textSelection(.enabled)
                        Spacer()
                        Button("关闭") { model.error = ""; model.notice = "" }
                    }.padding(10).background(.orange.opacity(0.12))
                }
                if !model.preferenceIssue.isEmpty {
                    HStack {
                        Text(model.preferenceIssue).textSelection(.enabled)
                        Spacer()
                        Button("重新读取") { model.filter.load() }
                    }.padding(10).background(.orange.opacity(0.12))
                }
                if model.configured && !model.online && !model.connectionIssue.isEmpty {
                    HStack {
                        Text(model.connectionIssue).textSelection(.enabled)
                        Spacer()
                        Button("立即重连") { model.reconnect() }
                        if model.selectedPage != .settings {
                            Button("查看设置") { model.selectedPage = .settings }
                        }
                    }.padding(10).background(.orange.opacity(0.12))
                }
                if !model.ruleError.isEmpty && model.draft == nil && model.importPreview == nil {
                    HStack {
                        Text(model.ruleError).foregroundStyle(.red)
                        Spacer()
                        Button("关闭") { model.ruleError = "" }
                    }.padding(10)
                }
                if !model.storageIssue.isEmpty {
                    Text(model.storageIssue).foregroundStyle(.orange).textSelection(.enabled)
                }
                if model.lost > 0 { Text("负载过高，已有 \(model.lost) 次流事件未完整记录。").foregroundStyle(.orange) }
                switch model.selectedPage ?? .live {
                case .live: LiveTable(feed: model.feed) { connections }
                case .history: connections
                case .traffic: TrafficView(model: model)
                case .diagnostics: HTTPDiagnosticsView()
                case .rules: RulesView(model: model)
                case .settings: settings
                }
            }
            .navigationTitle(model.selectedPage?.rawValue ?? "Skynet")
            .onChange(of: model.selectedPage) { old, new in
                model.search = ""
                selection = nil
                if new?.usesReport == true {
                    if old?.usesReport != true { model.query(reload: true) }
                    else if new == .traffic { model.criteria.focus = nil }
                } else if old?.usesReport == true {
                    model.criteria.focus = nil
                    model.releaseReport()
                }
            }
            .onChange(of: model.pageIndex) { selection = nil }
            .onChange(of: model.criteria) { selection = nil }
            .sheet(item: $model.draft) { rule in
                RuleEditor(rule: rule, model: model, editing: model.policy.rules.contains { $0.id == rule.id })
            }
            .alert("清空本地连接历史？", isPresented: $clear) {
                Button("取消", role: .cancel) {}
                Button("清空", role: .destructive) { model.clearHistory() }
            } message: { Text("将清空所有来源的历史，包括筛选条件以外的记录。当前连接仍可见，之后的流量更新会继续保存。") }
        }
    }

    private var connections: some View {
        let rows = flows
        let metrics = model.selectedPage == .history ? model.report.domains : model.feed.domains(for: rows)
        return VStack(spacing: 0) {
            if model.selectedPage == .history {
                TrafficControls(model: model)
                HStack {
                    Text("\(model.report.total.count) 条匹配连接").font(.headline)
                    Spacer()
                    Button("上一页") { model.pageIndex -= 1 }.disabled(model.querying || model.pageIndex <= 0)
                    Text("\(model.pageIndex + 1) / \(model.report.pages)").monospacedDigit()
                    Button("下一页") { model.pageIndex += 1 }
                        .disabled(model.querying || model.pageIndex + 1 >= model.report.pages)
                    Spacer()
                    if model.archiveName == nil {
                        Button("清空全部历史", role: .destructive) { clear = true }.disabled(model.storageBusy)
                    }
                }.padding(.horizontal).padding(.bottom, 10)
            } else {
                liveHeader(rows)
            }
            Divider()
            if metrics.total > 0 {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("可归属域名  \(DomainCounts.ratio(metrics.known, metrics.eligible))").fontWeight(.medium)
                        if let gap = metrics.missingToExceed95 {
                            Text(gap == 0 ? "已超过 95%" : "超过 95% 还差 \(gap) 条").font(.caption)
                        }
                        Spacer()
                        Text("全部扩展连接  \(DomainCounts.ratio(metrics.covered, metrics.total))")
                    }
                    Text("可归属出站中，系统提供 \(metrics.eligibleDirect) · DNS 推断 \(metrics.dnsHints) · 历史推断 \(metrics.priorHints) · 未知 \(metrics.eligible - metrics.known)")
                        .foregroundStyle(.secondary).font(.caption)
                }.monospacedDigit().padding(.horizontal).padding(.vertical, 8)
                .help("实时按列表、历史按全部匹配记录统计，不含隔离验收。可归属范围排除入站、本地与特殊地址、DNS 和发现服务。全量含 DNS 查询名。原始非空率 \(DomainCounts.ratio(metrics.original, metrics.total))")
                Divider()
            }
            Group {
                if model.selectedPage == .history {
                    Table(rows, selection: $selection) {
                        TableColumn("应用") { f in Text(f.app.name).lineLimit(1).help([f.app.details, f.app.path].filter { !$0.isEmpty }.joined(separator: "\n")) }.width(min: 115, ideal: 165)
                        TableColumn("远端") { f in Text(f.title).lineLimit(1).help(f.endpoint + "\n" + f.domainNote) }.width(min: 155, ideal: 220)
                        TableColumn("协议") { f in Text(f.transport) }.width(42)
                        TableColumn("方向") { f in Text(f.direction) }.width(42)
                        TableColumn("接收") { f in Text(bytes(f.received)).monospacedDigit() }.width(72)
                        TableColumn("发送") { f in Text(bytes(f.sent)).monospacedDigit() }.width(72)
                        TableColumn("决定") { f in
                            Text(f.outcome.rawValue).foregroundStyle(f.outcome.denied ? Color.red : f.outcome == .ask ? .orange : .secondary)
                        }.width(65)
                        TableColumn("开始") { f in Text(f.start, style: .time).monospacedDigit() }.width(88)
                    }
                    .id(model.pageIndex)
                } else {
                    LiveGrid(rows: rows, feed: model.feed, selection: $selection)
                }
            }
            .overlay {
                if rows.isEmpty { ContentUnavailableView("暂无匹配连接", systemImage: "network") }
            }
            Divider()
            if let flow = rows.first(where: { $0.id == selection }) {
                HStack {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("\(flow.app.name)  ·  \(flow.endpoint)  ·  \(flow.start.formatted())").fontWeight(.medium)
                        if model.selectedPage == .history {
                            Text("收发报告 · \(model.report.byteState(flow).rawValue)")
                        }
                        Text(flow.domainNote).foregroundStyle(.secondary)
                        Text(flow.app.details).foregroundStyle(.secondary)
                        if !flow.app.path.isEmpty { Text(flow.app.path).lineLimit(1).truncationMode(.middle) }
                    }.textSelection(.enabled)
                    Spacer()
                    Button("根据连接新建规则") {
                        model.ruleError = ""
                        model.draft = Rule(appKey: flow.app.key, appName: flow.app.name,
                                           network: flow.ip, port: flow.port > 0 ? flow.port : nil,
                                           transport: flow.transport, direction: flow.direction == "未知" ? "" : flow.direction)
                    }.disabled(model.archiveName != nil)
                }.padding()
            } else {
                Text(model.archiveName == nil ? "选择连接可查看签名和路径，或创建规则。" : "归档只读，选择连接可查看详情。").foregroundStyle(.secondary).padding(12)
            }
        }
    }

    private func liveHeader(_ rows: [Flow]) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 5) {
                Text("\(rows.count) 条连接").font(.title2.bold()).monospacedDigit()
                Text(model.online ? "系统过滤扩展 · 每秒更新收发字节" :
                        model.source == .checking ? "正在读取过滤配置，暂不采集本地快照" :
                        model.configured ? "正在等待扩展，未确认拦截状态" : "只读快照 · 每 2 秒刷新，不拦截，暂无字节统计")
                    .foregroundStyle(.secondary).font(.callout)
            }
            Spacer()
            if model.online && !rows.isEmpty {
                let known = rows.reduce(0) { $0 + ($1.app.identified ? 1 : 0) }
                Text("已识别 \(known)/\(rows.count)").monospacedDigit().font(.callout)
                    .help("当前列表中有应用路径或签名标识的连接。仅建连进程不计入。")
            }
            TextField("应用、域名、IP 或端口", text: $model.search).textFieldStyle(.roundedBorder).frame(width: 210)
            if model.online {
                Toggle("规则与询问", isOn: $model.policy.enabled).toggleStyle(.switch).disabled(!model.rulesReadable || model.testing)
            }
        }.padding()
    }

    private var settings: some View {
        Form {
            Section("网络过滤") {
                LabeledContent("当前状态", value: model.status)
                if model.filter.available {
                    HStack {
                        Button(model.configured && !model.online ? "修复连接" : "安装并启用扩展") { model.filter.activate() }
                        Button("停用") { model.filter.disable() }
                        Button("卸载扩展") { model.filter.disable(remove: true) }
                    }.disabled(model.source == .checking)
                    if model.configured && !model.online {
                        Text("客户端构建 \(Config.build) · 请检查「系统设置 → 通用 → 登录项与扩展 → 网络扩展」中的 SkynetFilter。「修复连接」将重新申请启用内置扩展并保存过滤配置，恢复后只观察。")
                    }
                    Toggle("规则与询问", isOn: $model.policy.enabled).disabled(!model.online || !model.rulesReadable || model.testing)
                    Text("默认观察。开启后未知 TCP 连接等待 30 秒，UDP 等待 8 秒，超时拒绝。")
                } else {
                    Text("此构建仅支持本地观察。使用开发者证书和描述文件构建后，才能安装系统扩展。")
                }
            }
            #if DEBUG
            if model.filter.available {
                Section("开发版 · 真机拦截验收") {
                    Text("仅对 Skynet 自身到 chatgpt.com 的 TCP 与 QUIC 握手做限时测试，不发送 HTTP 请求。其他应用保持观察，不写入用户规则。")
                    if model.testing {
                        Button("停止验收") { model.stopTrial("已手动停止") }
                    } else {
                        Button("开始隔离验收") { model.startTrial() }
                            .disabled(!model.online || model.confirmed || model.policy.enabled)
                    }
                    if !model.trialStatus.isEmpty { Text(model.trialStatus).textSelection(.enabled) }
                }
            }
            #endif
            Section("客户端失联时") {
                Picker("离线处理", selection: Binding(get: { model.policy.offline }, set: { model.setOffline($0) })) {
                    Text("全部放行（默认）").tag(OfflineMode.allow)
                    Text("短时沿用已启用规则").tag(OfflineMode.keepRules)
                }.disabled(!model.rulesReadable || model.testing)
                Text("仅在「规则与询问」已生效时适用。失联后待决定和未匹配连接放行。短时模式最多延续至最后通信后 60 秒，切换用户或重连后结束。")
            }
            StorageSettings(model: model, clear: $clear)
            Section("启动与隐私") {
                Toggle("登录时启动", isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() }))
                Text("仅在本机保存连接元数据。对带查询名的 UDP/53 连接，在内存中提取首个应答的地址与有效期，不保存报文。≈ 表示推断域名，仅用于显示、搜索与统计。关闭窗口后可在菜单栏打开 Skynet。")
            }
        }.formStyle(.grouped)
    }
}

private struct StorageSettings: View {
    @ObservedObject var model: Monitor
    @Binding var clear: Bool
    @ViewState private var pending: HistoryRetention?
    var body: some View {
        Section("连接历史与归档") {
            if let saved = model.retention {
                Picker("保留周期", selection: Binding(get: { saved }, set: { value in
                    guard saved != value else { return }
                    if value != .countOnly && (saved == .countOnly || value.rawValue < saved.rawValue) {
                        pending = value
                    } else { model.applyRetention(value) }
                })) {
                    ForEach(HistoryRetention.allCases, id: \.self) { Text($0.title).tag($0) }
                }
            } else { Text("正在读取历史存储设置…") }
            Text("最多保存最近 10,000 条。按连接开始时间计算，每天为 24 小时。达到任一限制就清理，已保存的归档文件不受影响。")
            HStack {
                Button("保存全部历史归档…") {
                    let panel = NSSavePanel()
                    panel.allowedContentTypes = [.json]
                    panel.nameFieldStringValue = "Skynet-History-\(Int(Date().timeIntervalSince1970)).json"
                    panel.message = "包含所有来源的应用标识、路径、域名和 IP，未加密。请选择受信任的位置。"
                    if panel.runModal() == .OK, let url = panel.url { model.saveArchive(url) }
                }.disabled(model.retention == nil)
                Button("只读打开归档…") {
                    let panel = NSOpenPanel()
                    panel.allowedContentTypes = [.json]
                    panel.allowsMultipleSelection = false
                    if panel.runModal() == .OK, let url = panel.url { model.openArchive(url) }
                }
                Spacer()
                Button("清空历史记录", role: .destructive) { clear = true }
                if model.storageBusy { ProgressView().controlSize(.small) }
            }
        }
        .disabled(model.storageBusy)
        .alert("缩短历史保留周期？", isPresented: Binding(get: { pending != nil },
                set: { if !$0 { pending = nil } }), presenting: pending) { value in
            Button("取消", role: .cancel) {}
            Button("应用并清理", role: .destructive) { model.applyRetention(value) }
        } message: { value in
            Text("将立即删除开始时间早于 \(value.rawValue) 天前的所有来源记录。此操作无法撤销。如需保留，请先取消并保存归档。")
        }
    }
}
