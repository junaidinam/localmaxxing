import AppKit
import Foundation

@MainActor
final class LocalMaxxingRuntimeCollectionViewController:
    NSViewController, NSTableViewDataSource, NSTableViewDelegate
{
    private let payloads: [LocalMaxxingRuntimeOutcomePayload]
    private let table = NSTableView()
    private let preview = NSTextView()
    private var selectedIndex = 0

    private lazy var artifactSidebarController: NSViewController = {
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("artifact"))
        column.title = "Artifacts"
        table.addTableColumn(column)
        table.headerView = nil
        table.rowHeight = 42
        table.dataSource = self
        table.delegate = self
        table.setAccessibilityLabel("Included artifacts")
        let list = NSScrollView()
        list.hasVerticalScroller = true
        list.documentView = table
        let controller = NSViewController()
        controller.view = list
        return controller
    }()

    init(activation: LocalMaxxingRuntimeActivation, index: LocalMaxxingRuntimeOutcomeIndex) throws {
        guard let records = activation.artifacts, records.count >= 2 else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        payloads = try records.map { try index.payload(id: $0.artifactID) }
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        preview.isEditable = false
        preview.isSelectable = true
        preview.usesFindBar = true
        preview.textContainerInset = NSSize(width: 24, height: 24)
        let content = NSScrollView()
        content.hasVerticalScroller = true
        content.documentView = preview
        content.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(content)
        NSLayoutConstraint.activate([
            content.topAnchor.constraint(equalTo: root.topAnchor),
            content.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            content.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            content.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
        _ = artifactSidebarController.view
        table.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
        renderSelection()
    }

    func numberOfRows(in tableView: NSTableView) -> Int { payloads.count }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let payload = payloads[row]
        let field = NSTextField(labelWithString:
            "\(payload.record.artifactID)\n\(payload.record.mediaType)"
        )
        field.maximumNumberOfLines = 2
        field.lineBreakMode = .byTruncatingTail
        return field
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        selectedIndex = max(0, table.selectedRow)
        renderSelection()
    }

    private func renderSelection() {
        guard selectedIndex < payloads.count else { return }
        let payload = payloads[selectedIndex]
        if payload.record.mediaType.hasPrefix("text/")
            || payload.record.mediaType == "application/json"
            || payload.record.mediaType == "application/x-ndjson" {
            preview.string = String(data: payload.data, encoding: .utf8)
                ?? "This verified original is not UTF-8 text."
        } else {
            preview.string = "\(payload.record.artifactID)\n\n"
                + "Type: \(payload.record.mediaType)\n"
                + "Size: \(payload.record.sizeBytes) bytes\n"
                + "SHA-256: \(payload.record.sha256)\n\n"
                + "This format has no passive collection preview. Export the verified original to open it in a trusted application."
        }
    }

    @objc private func exportSelected() {
        guard selectedIndex < payloads.count else { return }
        LocalMaxxingRuntimeExactExport.run(payloads[selectedIndex])
    }
}

extension LocalMaxxingRuntimeCollectionViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["collection-v1"] ?? []
    }

    var viewerSidebarController: NSViewController? { artifactSidebarController }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(
                label: "Included artifacts",
                value: String(payloads.count)
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Selected format",
                value: selectedIndex < payloads.count
                    ? payloads[selectedIndex].record.mediaType
                    : "None"
            ),
        ]
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        switch command {
        case .exportSelection:
            exportSelected()
        default:
            NSSound.beep()
        }
    }
}
