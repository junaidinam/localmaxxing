import AppKit
import Foundation

struct LocalMaxxingRuntimeDataSet: Equatable {
    static let maximumRows = 5_000
    static let maximumColumns = 100
    static let maximumCellCharacters = 4_096

    let headers: [String]
    let rows: [[String]]
    let totalRowCount: Int
    let truncated: Bool

    static func parse(_ data: Data, mediaType: String) throws -> LocalMaxxingRuntimeDataSet {
        guard let text = String(data: data, encoding: .utf8) else {
            throw LocalMaxxingRuntimeRendererError.textEncoding
        }
        let records: [[String: Any]]
        switch mediaType {
        case "application/json":
            let value = try JSONSerialization.jsonObject(with: data)
            if let values = value as? [[String: Any]] { records = values }
            else if let value = value as? [String: Any] { records = [value] }
            else { throw LocalMaxxingRuntimeRendererError.invalidPayload }
        case "application/x-ndjson":
            records = try text.split(whereSeparator: \.isNewline).map { line in
                guard let value = try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any] else {
                    throw LocalMaxxingRuntimeRendererError.invalidPayload
                }
                return value
            }
        case "text/csv", "text/tab-separated-values":
            let delimiter: Character = mediaType == "text/csv" ? "," : "\t"
            let table = parseDelimited(text, delimiter: delimiter)
            guard let first = table.first, !first.isEmpty else {
                throw LocalMaxxingRuntimeRendererError.invalidPayload
            }
            let headers = Array(first.prefix(maximumColumns)).map(clean)
            let rows = table.dropFirst().prefix(maximumRows).map { row in
                (0..<headers.count).map { index in index < row.count ? clean(row[index]) : "" }
            }
            return LocalMaxxingRuntimeDataSet(
                headers: headers,
                rows: rows,
                totalRowCount: max(0, table.count - 1),
                truncated: table.count - 1 > maximumRows || first.count > maximumColumns
            )
        default:
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        let allHeaders = Array(Set(records.flatMap(\.keys))).sorted()
        let headers = Array(allHeaders.prefix(maximumColumns))
        let rows = records.prefix(maximumRows).map { record in
            headers.map { clean(string(record[$0])) }
        }
        return LocalMaxxingRuntimeDataSet(
            headers: headers,
            rows: rows,
            totalRowCount: records.count,
            truncated: records.count > maximumRows || allHeaders.count > maximumColumns
        )
    }

    private static func string(_ value: Any?) -> String {
        guard let value else { return "" }
        if value is NSNull { return "null" }
        if let text = value as? String { return text }
        if JSONSerialization.isValidJSONObject(value),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) { return text }
        return String(describing: value)
    }

    private static func clean(_ value: String) -> String {
        String(value.prefix(maximumCellCharacters))
            .replacingOccurrences(of: "\u{0}", with: "")
    }

    private static func parseDelimited(_ source: String, delimiter: Character) -> [[String]] {
        var table: [[String]] = []
        var row: [String] = []
        var field = ""
        var quoted = false
        let values = Array(source)
        var index = 0
        while index < values.count {
            let character = values[index]
            if character == "\"" {
                if quoted, index + 1 < values.count, values[index + 1] == "\"" {
                    field.append("\"")
                    index += 1
                } else { quoted.toggle() }
            } else if character == delimiter && !quoted {
                row.append(field); field = ""
            } else if character.isNewline && !quoted {
                row.append(field); field = ""
                if row.contains(where: { !$0.isEmpty }) { table.append(row) }
                row = []
                if table.count > maximumRows + 1 { break }
            } else { field.append(character) }
            index += 1
        }
        if !field.isEmpty || !row.isEmpty {
            row.append(field)
            table.append(row)
        }
        return table
    }
}

@MainActor
final class LocalMaxxingRuntimeDataExplorerViewController:
    NSViewController, NSTableViewDataSource, NSTableViewDelegate
{
    private let primary: LocalMaxxingRuntimeOutcomePayload
    private let dataset: LocalMaxxingRuntimeDataSet
    private let dataCardSummary: String
    private var visibleRows: [[String]]
    private let table = NSTableView()
    private let sort = NSPopUpButton()
    private var ascending = true

    init(activation: LocalMaxxingRuntimeActivation, index: LocalMaxxingRuntimeOutcomeIndex) throws {
        primary = try index.primaryPayload()
        dataset = try LocalMaxxingRuntimeDataSet.parse(primary.data, mediaType: primary.record.mediaType)
        if let card = activation.artifacts?.first(where: { $0.role == "data_card" }),
           let payload = try? index.payload(id: card.artifactID),
           let text = String(data: payload.data, encoding: .utf8) {
            dataCardSummary = String(text.trimmingCharacters(in: .whitespacesAndNewlines).prefix(240))
        } else {
            dataCardSummary = "No data card was embedded."
        }
        visibleRows = dataset.rows
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        let summary = NSTextField(labelWithString:
            "\(dataset.totalRowCount) rows · \(dataset.headers.count) columns"
            + (dataset.truncated ? " · bounded preview" : "")
        )
        summary.textColor = dataset.truncated ? .systemOrange : .secondaryLabelColor
        summary.toolTip = dataCardSummary
        summary.setAccessibilityHelp(dataCardSummary)
        summary.translatesAutoresizingMaskIntoConstraints = false
        sort.addItems(withTitles: dataset.headers.isEmpty ? ["No columns"] : dataset.headers)
        sort.target = self
        sort.action = #selector(sortRows)
        sort.translatesAutoresizingMaskIntoConstraints = false
        let direction = NSButton(title: "Ascending", target: self, action: #selector(toggleDirection(_:)))
        direction.translatesAutoresizingMaskIntoConstraints = false
        for (index, header) in dataset.headers.enumerated() {
            let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("column-\(index)"))
            column.title = header
            column.minWidth = 100
            table.addTableColumn(column)
        }
        table.dataSource = self
        table.delegate = self
        table.usesAlternatingRowBackgroundColors = true
        table.columnAutoresizingStyle = .uniformColumnAutoresizingStyle
        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.hasHorizontalScroller = true
        scroll.documentView = table
        scroll.translatesAutoresizingMaskIntoConstraints = false
        [summary, sort, direction, scroll].forEach(root.addSubview)
        NSLayoutConstraint.activate([
            summary.topAnchor.constraint(equalTo: root.topAnchor, constant: 14),
            summary.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 18),
            sort.leadingAnchor.constraint(greaterThanOrEqualTo: summary.trailingAnchor, constant: 14),
            sort.centerYAnchor.constraint(equalTo: summary.centerYAnchor),
            direction.leadingAnchor.constraint(equalTo: sort.trailingAnchor, constant: 8),
            direction.centerYAnchor.constraint(equalTo: summary.centerYAnchor),
            direction.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -18),
            scroll.topAnchor.constraint(equalTo: summary.bottomAnchor, constant: 14),
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scroll.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
    }

    func numberOfRows(in tableView: NSTableView) -> Int { visibleRows.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        guard let tableColumn,
              let index = Int(tableColumn.identifier.rawValue.replacingOccurrences(of: "column-", with: "")),
              row < visibleRows.count, index < visibleRows[row].count else { return nil }
        let field = NSTextField(labelWithString: visibleRows[row][index])
        field.lineBreakMode = .byTruncatingTail
        field.toolTip = visibleRows[row][index]
        return field
    }

    private func filterRows(_ value: String) {
        let query = value.trimmingCharacters(in: .whitespacesAndNewlines)
        visibleRows = query.isEmpty ? dataset.rows : dataset.rows.filter { row in
            row.contains { $0.localizedCaseInsensitiveContains(query) }
        }
        sortRows()
    }

    @objc private func sortRows() {
        let column = max(0, sort.indexOfSelectedItem)
        visibleRows.sort { left, right in
            let lhs = column < left.count ? left[column] : ""
            let rhs = column < right.count ? right[column] : ""
            return ascending
                ? lhs.localizedStandardCompare(rhs) == .orderedAscending
                : lhs.localizedStandardCompare(rhs) == .orderedDescending
        }
        table.reloadData()
    }

    @objc private func toggleDirection(_ sender: NSButton) {
        ascending.toggle()
        sender.title = ascending ? "Ascending" : "Descending"
        sortRows()
    }

    @objc private func exportOriginal() { LocalMaxxingRuntimeExactExport.run(primary) }
}

extension LocalMaxxingRuntimeDataExplorerViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["data-explorer-v1"] ?? []
    }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(
                label: "Rows",
                value: String(dataset.totalRowCount)
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Columns",
                value: String(dataset.headers.count)
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Preview",
                value: dataset.truncated ? "Bounded" : "Complete"
            ),
        ]
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        switch command {
        case .search(let query):
            filterRows(query)
        case .exportPrimary:
            exportOriginal()
        default:
            NSSound.beep()
        }
    }
}
