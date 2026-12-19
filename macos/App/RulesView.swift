import SwiftUI
import UniformTypeIdentifiers

struct RulePreview: Identifiable {
    let id = UUID()
    let incoming: [Rule]
    let original: [Rule]
}

struct RulesView: View {
    @ObservedObject var model: Monitor
    @ViewState private var deleting: Rule?
    private var rules: [Rule] { model.policy.rules }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("规则优先级").font(.title2.bold())
                Text("\(rules.filter { !$0.paused }.count) / \(rules.count) 启用")
                    .foregroundStyle(.secondary).monospacedDigit()
                Spacer()
                Button("导入", systemImage: "square.and.arrow.down") { chooseFile() }
                Button("导出", systemImage: "square.and.arrow.up") { export() }.disabled(rules.isEmpty)
                Button("新建规则", systemImage: "plus") {
                    model.ruleError = ""
                    model.draft = Rule()
                }.buttonStyle(.borderedProminent).disabled(!model.rulesReadable || rules.count >= Policy.limit)
            }.padding()
            Text("按顺序应用首条匹配的启用规则。暂停的规则保留原位置。")
                .foregroundStyle(.secondary).padding(.horizontal)
            if !model.confirmed {
                Text("当前处于观察或离线状态，更改将保存在本机。")
                    .foregroundStyle(.secondary).padding(.horizontal).padding(.top, 4)
            }
            if !model.rulesReadable {
                Text("本地规则无法读取，请导入备份恢复。").foregroundStyle(.red).padding(.horizontal)
            }
            Divider().padding(.top, 12)
            List {
                ForEach(Array(rules.enumerated()), id: \.element.id) { i, rule in
                    HStack(spacing: 10) {
                        Text("\(i + 1)").monospacedDigit().foregroundStyle(.secondary).frame(width: 30)
                        Toggle("启用", isOn: Binding(get: { !rule.paused },
                            set: { model.change(.pause(rule.id, !$0)) }))
                            .labelsHidden().toggleStyle(.switch).controlSize(.small)
                            .help(rule.paused ? "恢复此规则" : "暂停此规则")
                        Text(rule.paused ? "暂停" : (rule.allow ? "允许" : "拒绝"))
                            .foregroundStyle(rule.paused ? Color.secondary : (rule.allow ? .green : .red))
                        VStack(alignment: .leading, spacing: 3) {
                            Text(rule.summary).lineLimit(2).help(rule.summary)
                            if !rule.appKey.isEmpty {
                                Text(rule.appKey).font(.caption).foregroundStyle(.secondary).textSelection(.enabled)
                            }
                        }.opacity(rule.paused ? 0.6 : 1)
                        Spacer()
                        Button { model.change(.move(rule.id, -1)) } label: { Image(systemName: "arrow.up") }
                            .disabled(i == 0).help("提高优先级").accessibilityLabel("上移")
                        Button { model.change(.move(rule.id, 1)) } label: { Image(systemName: "arrow.down") }
                            .disabled(i == rules.count - 1).help("降低优先级").accessibilityLabel("下移")
                        Button("编辑") { model.ruleError = ""; model.draft = rule }
                        Button("删除", role: .destructive) { deleting = rule }
                    }.buttonStyle(.borderless).padding(.vertical, 6)
                }
            }.overlay {
                if rules.isEmpty {
                    ContentUnavailableView("尚未设置规则", systemImage: "shield",
                        description: Text("新建规则，或从一条连接创建限定应用的规则。"))
                }
            }
        }
        .alert("删除这条规则？", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }),
               presenting: deleting) { rule in
            Button("取消", role: .cancel) {}
            Button("删除", role: .destructive) { model.change(.remove(rule.id)) }
        } message: { rule in Text(rule.summary) }
        .sheet(item: $model.importPreview) { preview in
            RuleImportView(model: model, preview: preview)
        }
    }

    private func chooseFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.json]
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            let rules = try RuleArchive.read(url)
            model.ruleError = ""
            model.importPreview = RulePreview(incoming: rules, original: model.policy.rules)
        } catch { model.ruleError = error.localizedDescription }
    }

    private func export() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Skynet-Rules.json"
        panel.allowedContentTypes = [.json]
        panel.message = "仅导出规则及顺序。文件包含应用标识和网络条件，请妥善保管。"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try RuleArchive.encode(rules).write(to: url, options: .atomic)
            model.ruleError = ""
            model.notice = "已导出 \(rules.count) 条规则"
        } catch { model.ruleError = error.localizedDescription }
    }
}

private struct RuleImportView: View {
    @ObservedObject var model: Monitor
    let preview: RulePreview
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("预览导入").font(.title2.bold())
            Text("将替换本地 \(preview.original.count) 条规则，导入 \(preview.incoming.count) 条。顺序与暂停状态会保留。")
            if !model.rulesReadable { Text("确认后将覆盖无法读取的本地规则。").foregroundStyle(.red) }
            if model.policy.enabled || model.confirmed {
                Text("规则模式已开启，替换可能影响待决定和新建的连接。").foregroundStyle(.orange)
            }
            List(preview.incoming) { rule in
                VStack(alignment: .leading) {
                    Text("\(rule.paused ? "已暂停 · " : "")\(rule.allow ? "允许" : "拒绝")  \(rule.summary)")
                    if !rule.appKey.isEmpty { Text(rule.appKey).font(.caption).foregroundStyle(.secondary) }
                }
            }.overlay { if preview.incoming.isEmpty { Text("此文件会清空全部规则。").foregroundStyle(.red) } }
            if !model.ruleError.isEmpty { Text(model.ruleError).foregroundStyle(.red) }
            HStack {
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button("确认替换", role: .destructive) {
                    if model.change(.replace(preview.incoming, expected: preview.original)) { dismiss() }
                }
            }
        }.padding(20).frame(width: 600, height: 460)
    }
}
