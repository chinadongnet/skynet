import SwiftUI
import UniformTypeIdentifiers

struct HTTPDiagnosticsView: View {
    @StateObject private var session = DiagnosticSession()
    @ViewState private var allowed = ""
    @ViewState private var denied = ""
    @ViewState private var consent = false
    @ViewState private var follow = false
    @ViewState private var picker: NSOpenPanel?
    private var scope: DiagnosticScope? {
        try? DiagnosticScope(allowed: allowed, denied: denied, consent: consent)
    }
    private func clear() {
        let pending = picker
        picker = nil
        pending?.cancel(nil)
        session.close()
        follow = false
        allowed = ""
        denied = ""
        consent = false
    }
    private func select() {
        guard let granted = scope, picker == nil else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.tabSeparatedText]
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        let live = follow
        panel.prompt = live ? "开始跟随" : "只读预览"
        picker = panel
        panel.begin { response in
            guard picker === panel else { return }
            picker = nil
            guard response == .OK, let url = panel.url else { clear(); return }
            session.load(url, scope: granted, follow: live)
            follow = false
            consent = false
            allowed = ""
            denied = ""
        }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Label("HTTPS 诊断预览", systemImage: "doc.text.magnifyingglass").font(.title2.bold())
                Spacer()
                if session.following && session.snapshot != nil {
                    Label(session.paused ? "已暂停显示 · 仍在读取" : "实时跟随", systemImage: session.paused ? "pause.circle" : "waveform")
                        .foregroundStyle(session.paused ? Color.orange : .green)
                    Button(session.paused ? "恢复显示" : "暂停显示") { session.togglePause() }
                }
                if session.snapshot != nil || session.loading {
                    Button(session.loading ? "取消读取" : "关闭并清除") { clear() }
                } else {
                    Text("默认关闭").foregroundStyle(.secondary)
                }
            }
            Text("只读分析自有应用生成的脱敏文件。不会解密网络流量、安装证书、修改代理或写入连接历史。")
                .foregroundStyle(.secondary)
            Divider()
            if let snapshot = session.snapshot {
                DiagnosticResults(snapshot: snapshot, session: session)
            } else if session.loading {
                ProgressView("正在检查文件和主机范围…").frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                authorization.disabled(picker != nil)
            }
        }
        .padding(20)
        .onDisappear { clear() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.sessionDidResignActiveNotification)) { _ in clear() }
        .onReceive(NSWorkspace.shared.notificationCenter.publisher(for: NSWorkspace.willSleepNotification)) { _ in clear() }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)) { _ in clear() }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.willCloseNotification)) { event in
            if let window = event.object as? NSWindow, !(window is NSPanel) { clear() }
        }
    }

    private var authorization: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Picker("读取方式", selection: $follow) {
                    Text("一次性预览").tag(false)
                    Text("实时跟随").tag(true)
                }.pickerStyle(.segmented).frame(maxWidth: 380)
                .onChange(of: follow) { consent = false }
                if follow {
                    Text("先读已有记录，再接收同一文件中追加的完整行。仅保留最近 10,000 条获准记录。暂停显示时仍会读取，关闭后停止。")
                        .foregroundStyle(.secondary)
                }
                Text("本次允许的主机").font(.headline)
                TextField("例如 api.example.org, static.example.org", text: $allowed)
                Text("仅精确匹配，用逗号或空格分隔。请勿填写网址、端口或通配符。")
                    .font(.callout).foregroundStyle(.secondary)
                Text("额外排除的域名（含子域）").font(.headline)
                TextField("例如 private.example.org", text: $denied)
                Text("排除优先。内置名称规则只能识别部分敏感主机，请在源应用中先移除认证、支付、医疗及其他敏感请求。")
                    .foregroundStyle(.secondary)
                GroupBox {
                    VStack(alignment: .leading, spacing: 7) {
                        Text("TSV 格式 · 最多 4 MiB、10,000 行数据").font(.headline)
                        Text(DiagnosticSnapshot.header.replacingOccurrences(of: "\t", with: "  "))
                            .font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        Text("首行必须是以上七列，使用制表符分隔。时间为 Unix 毫秒。含额外字段的文件将被拒绝。")
                    }.frame(maxWidth: .infinity, alignment: .leading).padding(6)
                }
                Toggle(follow ? "我确认文件来自自有应用且已脱敏，授权本次持续读取该文件的新增记录。"
                              : "我确认这些主机属于我的应用，文件已脱敏且不含敏感请求，仅授权本次读取。", isOn: $consent)
                    .onChange(of: allowed) { consent = false }
                    .onChange(of: denied) { consent = false }
                if consent && scope == nil { Text(DiagnosticError.scope.message).foregroundStyle(.orange) }
                if let error = session.error { Text(error.message).foregroundStyle(.red) }
                HStack {
                    Button("选择 TSV 文件…", action: select).buttonStyle(.borderedProminent).disabled(scope == nil)
                    Text("离开页面自动清除预览").foregroundStyle(.secondary)
                }
            }.textFieldStyle(.roundedBorder).padding(3)
        }
    }
}

private struct DiagnosticResults: View {
    let snapshot: DiagnosticSnapshot
    @ObservedObject var session: DiagnosticSession
    @ViewState private var query = DiagnosticQuery()
    @ViewState private var page = 0
    var body: some View {
        let rows = query.filtered(snapshot)
        let totals = DiagnosticTotals(rows)
        let pages = DiagnosticQuery.pages(rows.count)
        let index = min(page, pages - 1)
        VStack(spacing: 12) {
            HStack {
                Picker("主机", selection: $query.host) {
                    Text("全部主机").tag("")
                    if !query.host.isEmpty && !snapshot.hosts.contains(query.host) {
                        Text(query.host).tag(query.host)
                    }
                    ForEach(snapshot.hosts, id: \.self) { Text($0).tag($0) }
                }
                Picker("方法", selection: $query.method) {
                    Text("全部").tag("")
                    ForEach(HTTPMetric.methods, id: \.self) { Text($0).tag($0) }
                }.frame(width: 145)
                Text("状态码")
                TextField("100", text: $query.lower).frame(width: 54)
                Text("至")
                TextField("599", text: $query.upper).frame(width: 54)
                Button("重置") { query = DiagnosticQuery(); page = 0 }
            }.textFieldStyle(.roundedBorder)
            HStack {
                Toggle("限定时间", isOn: $query.useTime)
                if query.useTime {
                    DatePicker("从", selection: $query.start, displayedComponents: [.date, .hourAndMinute])
                    DatePicker("到此之前", selection: $query.end, displayedComponents: [.date, .hourAndMinute])
                }
                Spacer()
            }.controlSize(.small)
            if !query.valid { Text("请检查状态码区间（100–599）及起止时间。").foregroundStyle(.orange) }
            HStack(spacing: 18) {
                Text("4xx  \(totals.clientErrors)").foregroundStyle(.orange)
                Text("5xx  \(totals.serverErrors)").foregroundStyle(.red)
                Text("平均耗时  " + (totals.averageMS.map { String(format: "%.1f ms", $0) } ?? "—"))
                Spacer()
                Text("接收  " + String(totals.received) + " B")
                Text("发送  " + String(totals.sent) + " B")
            }.font(.callout).monospacedDigit().lineLimit(1).minimumScaleFactor(0.7)
                .padding(10).background(.quaternary, in: RoundedRectangle(cornerRadius: 8))
                .help("统计全部匹配记录，包含当前页以外的数据。")
            Table(DiagnosticQuery.page(rows, index)) {
                TableColumn("时间") { Text($0.time.formatted(date: .numeric, time: .standard)) }.width(min: 120, ideal: 160)
                TableColumn("主机", value: \.host).width(min: 120, ideal: 185)
                TableColumn("方法", value: \.method).width(66)
                TableColumn("状态") { Text(String($0.status)) }.width(45)
                TableColumn("耗时 ms") { Text($0.durationMS.formatted()) }.width(70)
                TableColumn("接收 B") { Text($0.received.formatted()) }
                TableColumn("发送 B") { Text($0.sent.formatted()) }
            }.overlay {
                if rows.isEmpty { ContentUnavailableView("没有符合条件的诊断记录", systemImage: "doc.text.magnifyingglass") }
            }
            HStack {
                Text("匹配 \(rows.count) / \(snapshot.rows.count) 条 · 累计排除 \(snapshot.excluded) 条").foregroundStyle(.secondary)
                Spacer()
                Button("上一页") { page = index - 1 }.disabled(index == 0)
                Text("\(index + 1) / \(pages)").monospacedDigit()
                Button("下一页") {
                    if session.following && !session.paused { session.togglePause() }
                    page = index + 1
                }.disabled(index + 1 >= pages)
            }
        }.onChange(of: query) { page = 0 }
            .onChange(of: session.paused) { if !session.paused { page = 0 } }
    }
}
