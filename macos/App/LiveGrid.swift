import AppKit
import Combine
import SwiftUI

func bytes(_ n: UInt64?) -> String {
    guard let n else { return "—" }
    return ByteCountFormatter.string(fromByteCount: Int64(clamping: n), countStyle: .file)
}

private final class ByteField: NSTextField {
    private var last: UInt64?
    func show(_ value: UInt64?) {
        guard value != last || stringValue.isEmpty else { return }
        last = value
        stringValue = bytes(value)
    }
}

// Keep the table and its selection alive while rows move. The detail pane and
// filters remain SwiftUI views. History continues to use its frozen snapshot.
struct LiveGrid: NSViewRepresentable {
    let rows: [Flow]
    let feed: LiveFeed
    @Binding var selection: UUID?

    func makeCoordinator() -> Coordinator { Coordinator(feed, $selection) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.autohidesScrollers = true
        scroll.documentView = context.coordinator.table
        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        context.coordinator.render(rows, selection: $selection)
    }

    @MainActor final class Coordinator: NSObject, NSTableViewDataSource, NSTableViewDelegate {
        let table = NSTableView()
        private let feed: LiveFeed
        private var selection: Binding<UUID?>
        private var rows: [Flow] = []
        private var updating = false
        private var subscription: AnyCancellable?
        private static let time: DateFormatter = {
            let format = DateFormatter()
            format.timeStyle = .medium
            return format
        }()

        init(_ feed: LiveFeed, _ selection: Binding<UUID?>) {
            self.feed = feed
            self.selection = selection
            super.init()
            table.style = .inset
            table.usesAlternatingRowBackgroundColors = true
            table.allowsColumnReordering = false
            table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
            for kind in Column.allCases {
                let (title, width, minimum) = kind.spec
                let column = NSTableColumn(identifier: .init(String(kind.rawValue)))
                column.title = title
                column.minWidth = minimum
                column.width = width
                if width == minimum { column.resizingMask = [] }
                table.addTableColumn(column)
            }
            table.dataSource = self
            table.delegate = self
            subscription = feed.bytesChanged.sink { [weak self] in self?.updateCells(bytesOnly: true) }
        }

        func render(_ latest: [Flow], selection: Binding<UUID?>) {
            self.selection = selection
            updating = true
            defer { updating = false }
            let old = rows
            rows = latest
            if old.count != rows.count { table.noteNumberOfRowsChanged() }
            updateCells(previous: old)
            let index = selection.wrappedValue.flatMap { id in rows.firstIndex { $0.id == id } }
            if let index {
                if table.selectedRow != index {
                    table.selectRowIndexes(IndexSet(integer: index), byExtendingSelection: false)
                }
            } else if table.selectedRow >= 0 {
                table.deselectAll(nil)
            }
        }

        func tableViewSelectionDidChange(_ notification: Notification) {
            guard !updating else { return }
            let index = table.selectedRow
            selection.wrappedValue = rows.indices.contains(index) ? rows[index].id : nil
        }

        func numberOfRows(in tableView: NSTableView) -> Int { rows.count }

        private func current(_ row: Flow) -> Flow {
            guard let latest = feed.active[row.id], latest.start == row.start else { return row }
            return latest
        }

        // Include prefetched rows. Cells created later consult the latest counters
        // by ID and start time, even when the table snapshot predates the update.
        private func updateCells(previous: [Flow] = [], bytesOnly: Bool = false) {
            table.enumerateAvailableRowViews { [self] view, index in
                guard rows.indices.contains(index) else { return }
                let row = rows[index]
                let changed = !bytesOnly && (!previous.indices.contains(index) || previous[index] != row)
                let latest = current(row)
                for column in Column.allCases where changed || column.isByteCount {
                    if let label = view.view(atColumn: column.rawValue) as? NSTextField {
                        configure(label, column: column, row: latest)
                    }
                }
            }
        }

        private enum Column: Int, CaseIterable {
            case app, endpoint, transport, direction, received, sent, outcome, start
            var isByteCount: Bool { self == .received || self == .sent }
            var spec: (title: String, width: CGFloat, minimum: CGFloat) {
                switch self {
                case .app: ("应用", 165, 115)
                case .endpoint: ("远端", 220, 155)
                case .transport: ("协议", 48, 48)
                case .direction: ("方向", 48, 48)
                case .received: ("接收", 78, 78)
                case .sent: ("发送", 78, 78)
                case .outcome: ("决定", 70, 70)
                case .start: ("开始", 96, 96)
                }
            }
        }

        func tableView(_ tableView: NSTableView, viewFor column: NSTableColumn?, row index: Int) -> NSView? {
            guard let id = column?.identifier, let number = Int(id.rawValue),
                  let kind = Column(rawValue: number), rows.indices.contains(index) else { return nil }
            let field: NSTextField
            if let existing = tableView.makeView(withIdentifier: id, owner: nil) as? NSTextField {
                field = existing
            } else {
                field = kind.isByteCount ? ByteField(labelWithString: "") : NSTextField(labelWithString: "")
                field.identifier = id
                field.lineBreakMode = .byTruncatingTail
                field.maximumNumberOfLines = 1
                if kind.isByteCount || kind == .start {
                    field.font = .monospacedDigitSystemFont(ofSize: NSFont.systemFontSize, weight: .regular)
                }
            }
            configure(field, column: kind, row: current(rows[index]))
            return field
        }

        private func configure(_ label: NSTextField, column: Column, row f: Flow) {
            switch column {
            case .app:
                label.stringValue = f.app.name
                label.toolTip = [f.app.details, f.app.path].filter { !$0.isEmpty }.joined(separator: "\n")
            case .endpoint:
                label.stringValue = f.title
                label.toolTip = f.endpoint + "\n" + f.domainNote
            case .transport: label.stringValue = f.transport
            case .direction: label.stringValue = f.direction
            case .received: (label as? ByteField)?.show(f.received)
            case .sent: (label as? ByteField)?.show(f.sent)
            case .start: label.stringValue = Self.time.string(from: f.start)
            case .outcome:
                label.stringValue = f.outcome.rawValue
                label.textColor = f.outcome.denied ? .systemRed : f.outcome == .ask ? .systemOrange : .secondaryLabelColor
            }
        }
    }
}
