import SwiftUI

struct RuleEditor: View {
    @ViewState var rule: Rule
    @ObservedObject var model: Monitor
    let editing: Bool
    @Environment(\.dismiss) private var dismiss
    @ViewState private var port = ""
    @ViewState private var useIdentity = true
    private var result: Rule {
        var r = rule
        if !useIdentity { r.appKey = ""; r.appName = "" }
        r.network = rule.network.trimmingCharacters(in: .whitespaces)
        r.domain = rule.domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        r.port = port.isEmpty ? nil : (Int(port) ?? -1)
        return r
    }
    var body: some View {
        VStack {
            Text(editing ? "编辑防火墙规则" : "新建防火墙规则").font(.title2.bold()).padding(.top)
            Form {
                if !rule.appKey.isEmpty {
                    Toggle("仅限 \(rule.appName)", isOn: $useIdentity)
                    Text(rule.appKey).font(.caption).textSelection(.enabled)
                } else {
                    Text("此规则适用于所有应用。要限定应用，请从已验证身份的连接创建。").foregroundStyle(.orange)
                }
                Picker("操作", selection: $rule.allow) { Text("拒绝").tag(false); Text("允许").tag(true) }
                Picker("方向", selection: $rule.direction) { Text("任意").tag(""); Text("入站").tag("入站"); Text("出站").tag("出站") }
                Picker("协议", selection: $rule.transport) { Text("任意").tag(""); Text("TCP").tag("TCP"); Text("UDP").tag("UDP") }
                TextField("远端 IP / CIDR", text: $rule.network, prompt: Text("例如 192.0.2.0/24"))
                TextField("域名", text: $rule.domain, prompt: Text("例如 *.example.com"))
                TextField("远端端口", text: $port, prompt: Text("1–65535"))
                Text("已填写的条件须同时满足。至少限定一项应用、地址、域名或端口。系统未提供域名时，域名规则不匹配。").foregroundStyle(.secondary)
            }.formStyle(.grouped)
            if !model.ruleError.isEmpty { Text(model.ruleError).foregroundStyle(.red) }
            HStack {
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(editing ? "保存更改" : "保存到首位") {
                    if model.change(editing ? .edit(result) : .insert(result)) { dismiss() }
                }.disabled(!result.valid).keyboardShortcut(.defaultAction)
            }.padding()
        }.frame(width: 510, height: 525)
        .onAppear { port = rule.port.map(String.init) ?? "" }
    }
}

struct PromptView: View {
    @ObservedObject var model: Monitor
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let f = model.pending.first {
                HStack {
                    Image(systemName: "shield.lefthalf.filled").font(.title).foregroundStyle(.blue)
                    Text(f.app.name).font(.title2.bold()).lineLimit(1)
                    Spacer()
                    Text("\(model.pending.count) 条待决定").foregroundStyle(.secondary)
                }
                Text("\(f.direction)  ·  \(f.transport)  ·  \(f.title)").font(.headline).textSelection(.enabled)
                if f.domainHint != nil { Text(f.domainNote).font(.caption).lineLimit(1) }
                Text(f.app.details).lineLimit(2).help(f.app.details).textSelection(.enabled)
                Text(f.app.path.isEmpty ? f.endpoint : f.app.path).lineLimit(1).truncationMode(.middle).foregroundStyle(.secondary)
                if let deadline = f.deadline {
                    TimelineView(.periodic(from: Date(), by: 1)) { context in
                        Text("剩余 \(max(0, Int(ceil(deadline.timeIntervalSince(context.date))))) 秒，超时将拒绝。")
                            .monospacedDigit().foregroundStyle(.orange)
                    }
                }
                if !model.ruleError.isEmpty { Text(model.ruleError).foregroundStyle(.red).font(.caption) }
                Divider()
                Text(f.app.key.isEmpty ? "无法验证应用身份，只能决定本次连接。" : model.policy.rules.count >= Policy.limit ? "规则已满，只能决定本次连接。" : "永久决定适用于此应用的所有目标和方向。").font(.caption)
                HStack {
                    Button("本次拒绝") { model.answer(f, allow: false, remember: false) }
                    Button("本次允许") { model.answer(f, allow: true, remember: false) }
                    Spacer()
                    Button("永久拒绝") { model.answer(f, allow: false, remember: true) }.disabled(f.app.key.isEmpty || model.policy.rules.count >= Policy.limit)
                    Button("永久允许") { model.answer(f, allow: true, remember: true) }.disabled(f.app.key.isEmpty || model.policy.rules.count >= Policy.limit)
                }
            }
        }.padding(20).frame(width: 480, height: 340)
    }
}
