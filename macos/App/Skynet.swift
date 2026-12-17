import SwiftUI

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
            MenuContent(model: model)
        }
    }
}

struct MenuContent: View {
    @ObservedObject var model: Monitor
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        Text("Skynet · \(model.status)")
        Text("\(model.live.count) 条连接，\(model.pending.count) 条待决定")
        Button("显示主窗口") { openWindow(id: "main"); NSApp.activate(ignoringOtherApps: true) }
        if model.online && model.rulesReadable && !model.testing { Toggle("规则与询问", isOn: $model.policy.enabled) }
        Divider()
        Button("退出 Skynet") { NSApp.terminate(nil) }.keyboardShortcut("q")
    }
}

enum Page: String, CaseIterable, Identifiable {
    case live = "实时连接", history = "连接历史", rules = "防火墙规则", settings = "设置"
    var id: Self { self }
    var icon: String {
        switch self {
        case .live: "waveform.path.ecg"
        case .history: "clock.arrow.circlepath"
        case .rules: "line.3.horizontal.decrease.circle"
        case .settings: "gearshape"
        }
    }
}

private func bytes(_ n: UInt64?) -> String {
    guard let n else { return "—" }
    return ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .file)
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
                    Text("Skynet 0.1.3  ·  Apple Silicon").font(.caption).foregroundStyle(.secondary)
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
                if model.lost > 0 { Text("负载过高，已有 \(model.lost) 次流事件未完整记录。").foregroundStyle(.orange) }
                switch model.selectedPage ?? .live {
                case .live, .history: connections
                case .rules: RulesView(model: model)
                case .settings: settings
                }
            }
            .navigationTitle(model.selectedPage?.rawValue ?? "Skynet")
            .onChange(of: model.selectedPage) {
                model.search = ""
                selection = nil
                if model.selectedPage == .history { model.query() }
            }
            .sheet(item: $model.draft) { rule in
                RuleEditor(rule: rule, model: model, editing: model.policy.rules.contains { $0.id == rule.id })
            }
            .alert("清空本地连接历史？", isPresented: $clear) {
                Button("取消", role: .cancel) {}
                Button("清空", role: .destructive) { model.clearHistory() }
            } message: { Text("当前连接仍可见。之后收到的新记录和流量更新会继续保存。") }
        }
    }

    private var connections: some View {
        let rows = flows
        let metrics = rows.reduce(into: DomainCounts()) { $0.add($1) }
        return VStack(spacing: 0) {
            HStack {
                VStack(alignment: .leading, spacing: 5) {
                    Text("\(rows.count) 条连接").font(.title2.bold()).monospacedDigit()
                    Text(model.selectedPage == .history ? "最近 10,000 条中最多显示 500 条匹配记录" :
                            model.online ? "系统过滤扩展 · 每秒更新收发字节" :
                            model.configured ? "正在等待扩展，未确认拦截状态" : "只读快照 · 每 2 秒刷新，不拦截，暂无字节统计")
                        .foregroundStyle(.secondary).font(.callout)
                }
                Spacer()
                if model.online && model.selectedPage == .live && !rows.isEmpty {
                    let known = rows.filter { $0.app.identified }.count
                    Text("已识别 \(known)/\(rows.count)").monospacedDigit().font(.callout)
                        .help("当前列表中有应用路径或签名标识的连接。仅建连进程不计入。")
                }
                TextField("应用、域名、IP 或端口", text: $model.search).textFieldStyle(.roundedBorder).frame(width: 210)
                if model.selectedPage == .history {
                    Button("清空历史") { clear = true }
                } else if model.online {
                    Toggle("规则与询问", isOn: $model.policy.enabled).toggleStyle(.switch).disabled(!model.rulesReadable || model.testing)
                }
            }.padding()
            Divider()
            if metrics.total > 0 {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("可归属域名  \(DomainCounts.ratio(metrics.known, metrics.eligible))").fontWeight(.medium)
                        Spacer()
                        Text("全部扩展连接  \(DomainCounts.ratio(metrics.covered, metrics.total))")
                    }
                    Text("可归属出站中，系统提供 \(metrics.eligibleDirect) · DNS 推断 \(metrics.dnsHints) · 历史推断 \(metrics.priorHints) · 未知 \(metrics.eligible - metrics.known)")
                        .foregroundStyle(.secondary).font(.caption)
                }.monospacedDigit().padding(.horizontal).padding(.vertical, 8)
                .help("仅统计当前列表中的扩展记录。可归属范围排除入站、本地与特殊地址、DNS 和发现服务。全量含 DNS 查询名。原始非空率 \(DomainCounts.ratio(metrics.original, metrics.total))")
                Divider()
            }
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
            .overlay {
                if rows.isEmpty { ContentUnavailableView("暂无匹配连接", systemImage: "network") }
            }
            Divider()
            if let flow = rows.first(where: { $0.id == selection }) {
                HStack {
                    VStack(alignment: .leading, spacing: 5) {
                        Text("\(flow.app.name)  ·  \(flow.endpoint)  ·  \(flow.start.formatted())").fontWeight(.medium)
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
                    }
                }.padding()
            } else {
                Text("选择连接可查看签名和路径，或创建规则。").foregroundStyle(.secondary).padding(12)
            }
        }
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
                    }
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
            Section("启动与隐私") {
                Toggle("登录时启动", isOn: Binding(get: { model.login }, set: { _ in model.toggleLogin() }))
                Text("仅在本机保存连接元数据。对带查询名的 UDP/53 连接，在内存中提取首个应答的地址与有效期，不保存报文。≈ 表示推断域名，仅用于显示、搜索与统计。关闭窗口后可在菜单栏打开 Skynet。")
                Button("清空历史记录") { clear = true }
            }
        }.formStyle(.grouped)
    }
}
