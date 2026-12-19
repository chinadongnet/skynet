import SwiftUI
import UniformTypeIdentifiers

private func volume(_ n: UInt128, reports: Int) -> String {
    guard reports > 0 else { return "—" }
    if n > UInt128(Int64.max) { return String(format: "%.2f EB", Double(n) / 1e18) }
    return ByteCountFormatter.string(fromByteCount: Int64(n), countStyle: .file)
}

struct TrafficControls: View {
    @ObservedObject var model: Monitor
    @ViewState private var showingFilters = false
    private var advanced: [String] {
        let q = model.criteria
        return [q.application, q.domain, q.port, q.direction, q.transport, q.outcome,
                q.origin == .any ? "" : q.origin.rawValue, q.byteState?.rawValue ?? ""].filter { !$0.isEmpty }
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            if let name = model.archiveName {
                HStack {
                    Label("只读归档 · \(name)", systemImage: "archivebox").lineLimit(1).truncationMode(.middle)
                    Spacer()
                    Button("返回本机历史") { model.closeArchive() }
                }
                Text("相对时间以归档时刻为准。离开历史与统计页面将关闭归档。").font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                TextField("应用、域名、IP、端口或判定", text: $model.criteria.term)
                    .textFieldStyle(.roundedBorder).frame(minWidth: 130, maxWidth: .infinity)
                Picker("数据", selection: $model.criteria.source) {
                    ForEach(TrafficSource.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.labelsHidden().frame(width: 104)
                Picker("时间范围", selection: $model.criteria.period) {
                    ForEach(TrafficPeriod.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.labelsHidden().frame(width: 135)
                Button(advanced.isEmpty ? "筛选" : "筛选 \(advanced.count)", systemImage: "line.3.horizontal.decrease.circle") {
                    showingFilters.toggle()
                }.popover(isPresented: $showingFilters) { filters }
                if model.archiveName == nil {
                    Button { model.query(reload: true) } label: { Image(systemName: "arrow.clockwise") }
                        .disabled(model.querying).help("重新载入最新记录").accessibilityLabel("刷新")
                }
                Menu("导出") {
                    Button("全部匹配的明细 CSV") { save(summary: false) }
                    Button("当前分组汇总 CSV") { save(summary: true) }
                }.fixedSize().disabled(model.querying || model.exporting || model.report.entries.isEmpty)
            }
            if model.criteria.period == .custom {
                HStack {
                    DatePicker("开始", selection: $model.criteria.lower, displayedComponents: [.date,.hourAndMinute])
                    DatePicker("结束前", selection: $model.criteria.upper, displayedComponents: [.date,.hourAndMinute])
                }.controlSize(.small)
            }
            HStack(spacing: 6) {
                if let issue = model.criteria.validation {
                    Text(issue).foregroundStyle(.red)
                } else if model.querying {
                    ProgressView().controlSize(.small)
                    Text("正在计算…")
                } else {
                    Text("\(model.archiveName == nil ? "更新" : "归档")于 \(model.report.asOf.formatted(date: .abbreviated, time: .standard)) · 保留 \(model.report.retained) 条")
                        .help("翻页和导出使用同一份数据，最多 10,000 条。")
                }
                if let focus = model.criteria.focus {
                    Button { model.criteria.focus = nil } label: {
                        Label(focus.label, systemImage: "xmark.circle.fill").lineLimit(1)
                    }.buttonStyle(.borderless).help("取消分组限定")
                }
                if !advanced.isEmpty {
                    Text(advanced.joined(separator: " · ")).lineLimit(1).help(advanced.joined(separator: " · "))
                }
                Spacer()
                Button("重置") { model.criteria = TrafficQuery() }.buttonStyle(.link)
            }.font(.caption).foregroundStyle(.secondary)
        }.padding(.horizontal).padding(.vertical, 10)
    }
    private var filters: some View {
        VStack {
            Form {
                TextField("应用或签名标识", text: $model.criteria.application)
                TextField("域名包含", text: $model.criteria.domain)
                TextField("远端端口", text: $model.criteria.port, prompt: Text("1–65535"))
                Picker("协议", selection: $model.criteria.transport) {
                    Text("全部").tag(""); Text("TCP").tag("TCP"); Text("UDP").tag("UDP")
                }
                Picker("方向", selection: $model.criteria.direction) {
                    Text("全部").tag(""); Text("出站").tag("出站"); Text("入站").tag("入站")
                }
                Picker("判定", selection: $model.criteria.outcome) {
                    Text("全部").tag("")
                    ForEach(Outcome.allCases, id: \.rawValue) { Text($0.rawValue).tag($0.rawValue) }
                }
                Picker("收发报告", selection: $model.criteria.byteState) {
                    Text("全部").tag(nil as ByteReportState?)
                    ForEach(ByteReportState.allCases, id: \.self) { Text($0.rawValue).tag(Optional($0)) }
                }
                Picker("域名来源", selection: $model.criteria.origin) {
                    ForEach(NameSource.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
            }.formStyle(.grouped)
            HStack {
                Text(model.criteria.validation ?? "所有条件同时满足").foregroundStyle(.secondary)
                Spacer()
                Button("完成") { showingFilters = false }.keyboardShortcut(.defaultAction)
            }.padding([.horizontal,.bottom])
        }.frame(width: 370, height: 446)
    }
    private func save(summary: Bool) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = summary ? "Skynet-Traffic.csv" : "Skynet-Connections.csv"
        panel.message = "导出当前匹配的全部记录或分组，可能包含应用标识、域名和 IP。文件仅保存到所选位置。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        model.exportReport(to: url, summary: summary)
    }
}

struct TrafficView: View {
    @ViewState private var groupIndex = 0
    private var page: Int { min(groupIndex, model.report.groupPages - 1) }
    @ObservedObject var model: Monitor
    private var total: TrafficTotal { model.report.total }
    private func metric(_ label: String, _ value: String, _ note: String, _ color: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(label).font(.callout).foregroundStyle(.secondary)
            Text(value).font(.title2.bold()).monospacedDigit().foregroundStyle(color)
                .lineLimit(1).minimumScaleFactor(0.7)
            Text(note).font(.caption).foregroundStyle(.secondary)
        }.frame(maxWidth: .infinity, alignment: .leading).padding(12)
            .background(color.opacity(0.07), in: RoundedRectangle(cornerRadius: 10))
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            TrafficControls(model: model)
            HStack {
                metric("连接", String(total.count), "\(model.report.groups.count) 个分组", .primary)
                metric("接收", volume(total.received, reports: total.receivedReports),
                       "\(total.receivedReports) 条有报告", .blue)
                metric("发送", volume(total.sent, reports: total.sentReports),
                       "\(total.sentReports) 条有报告", .teal)
                metric("拒绝", String(total.denied), "含超时拒绝", .orange)
            }.padding(.horizontal)
            HStack {
                Picker("分组", selection: Binding(get: { model.criteria.group }, set: { group in
                    var next = model.criteria
                    next.group = group
                    next.focus = nil
                    next.order = (group == .hour || group == .day) ? .newest : .traffic
                    model.criteria = next
                })) {
                    ForEach(TrafficGroup.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.pickerStyle(.segmented).frame(maxWidth: 340)
                Spacer()
                Picker("降序", selection: $model.criteria.order) {
                    ForEach(TrafficOrder.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }.frame(width: 155)
            }.padding()
            results.id(page)
                .onChange(of: model.criteria) { groupIndex = 0 }
                .onChange(of: model.report.asOf) { groupIndex = 0 }
            HStack {
                Menu("收发报告") {
                    Button("全部状态") { model.criteria.byteState = nil }
                    Divider()
                    ForEach(ByteReportState.allCases, id: \.self) { state in
                        Button("\(state.rawValue) · \(total.reports[state, default: 0])") {
                            model.criteria.byteState = state
                        }.disabled(total.reports[state] == nil)
                    }
                }.fixedSize().help("统计当前筛选结果。等待首报仅指快照时仍在扩展列表中，等待时间不代表丢失。")
                Text("按开始时间归组。— 表示暂无报告。")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
                if model.report.groupPages > 1 {
                    Button("上一页") { groupIndex = page - 1 }.disabled(model.querying || page == 0)
                    Text("\(page + 1) / \(model.report.groupPages)").monospacedDigit()
                    Button("下一页") { groupIndex = page + 1 }
                        .disabled(model.querying || page + 1 >= model.report.groupPages)
                }
            }.padding(12)
        }
    }
    private var results: some View {
        let maxVolume = model.report.maxVolume
        return Table(model.report.groupPage(page)) {
            TableColumn(model.report.query.group.rawValue) { group in
                VStack(alignment: .leading, spacing: 4) {
                    Text(group.key.label).lineLimit(1).help(group.key.label + "\n" + group.key.detail)
                    if maxVolume > 0 && group.volume > 0 {
                        Capsule().fill(.blue.opacity(0.65)).frame(height: 3)
                            .scaleEffect(x: Double(group.volume) / Double(maxVolume), y: 1, anchor: .leading)
                            .help("收发总量相对最大分组的比例")
                    }
                }.padding(.vertical, 4)
            }.width(min: 145, ideal: 230)
            TableColumn("连接") { Text(String($0.count)).monospacedDigit() }.width(58)
            TableColumn("接收") { Text(volume($0.received, reports: $0.receivedReports)).monospacedDigit() }.width(92)
            TableColumn("发送") { Text(volume($0.sent, reports: $0.sentReports)).monospacedDigit() }.width(92)
            TableColumn("拒绝") { Text(String($0.denied)).monospacedDigit() }.width(52)
            TableColumn("推断") { Text(String($0.inferred)).monospacedDigit() }.width(52)
            TableColumn("明细") { group in
                Button("查看") {
                    model.criteria.focus = group.key
                    model.selectedPage = .history
                }.buttonStyle(.link).disabled(model.querying)
            }.width(48)
        }.overlay {
            if model.report.groups.isEmpty && !model.querying {
                ContentUnavailableView("暂无匹配连接", systemImage: "chart.bar")
            }
        }
    }
}
