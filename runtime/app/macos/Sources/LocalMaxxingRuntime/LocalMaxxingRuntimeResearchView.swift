import AppKit
import Foundation

@MainActor
final class LocalMaxxingRuntimeResearchViewController: NSViewController {
    private let activation: LocalMaxxingRuntimeActivation
    private let reportController: LocalMaxxingRuntimeDocumentViewController
    private let sourceLedger: LocalMaxxingRuntimeOutcomePayload

    private lazy var sourcesController: NSViewController = {
        let sidebar = NSView()
        let heading = NSTextField(labelWithString: "Sources")
        heading.font = .systemFont(ofSize: 15, weight: .semibold)
        heading.translatesAutoresizingMaskIntoConstraints = false
        let sourceScroll = NSScrollView()
        sourceScroll.hasVerticalScroller = true
        sourceScroll.translatesAutoresizingMaskIntoConstraints = false
        let sourceText = NSTextView()
        sourceText.isEditable = false
        sourceText.isSelectable = true
        sourceText.usesFindBar = true
        sourceText.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        sourceText.textContainerInset = NSSize(width: 12, height: 12)
        sourceText.string = String(data: sourceLedger.data, encoding: .utf8)
            ?? "The verified source ledger is not text-renderable. Export it to inspect the original bytes."
        sourceText.setAccessibilityLabel("Verified source ledger")
        sourceScroll.documentView = sourceText
        let export = NSButton(
            title: "Export Sources…",
            target: self,
            action: #selector(exportSources)
        )
        export.translatesAutoresizingMaskIntoConstraints = false
        for child in [heading, sourceScroll, export] {
            sidebar.addSubview(child)
        }
        NSLayoutConstraint.activate([
            heading.topAnchor.constraint(equalTo: sidebar.topAnchor, constant: 16),
            heading.leadingAnchor.constraint(equalTo: sidebar.leadingAnchor, constant: 14),
            heading.trailingAnchor.constraint(equalTo: sidebar.trailingAnchor, constant: -14),
            sourceScroll.topAnchor.constraint(equalTo: heading.bottomAnchor, constant: 10),
            sourceScroll.leadingAnchor.constraint(equalTo: sidebar.leadingAnchor),
            sourceScroll.trailingAnchor.constraint(equalTo: sidebar.trailingAnchor),
            sourceScroll.bottomAnchor.constraint(equalTo: export.topAnchor, constant: -10),
            export.leadingAnchor.constraint(equalTo: sidebar.leadingAnchor, constant: 12),
            export.trailingAnchor.constraint(lessThanOrEqualTo: sidebar.trailingAnchor, constant: -12),
            export.bottomAnchor.constraint(equalTo: sidebar.bottomAnchor, constant: -12),
        ])
        let controller = NSViewController()
        controller.view = sidebar
        return controller
    }()

    init(activation: LocalMaxxingRuntimeActivation, index: LocalMaxxingRuntimeOutcomeIndex) throws {
        self.activation = activation
        reportController = try LocalMaxxingRuntimeDocumentViewController(
            activation: activation,
            index: index
        )
        guard let source = activation.artifacts?.first(where: { $0.role == "source_ledger" }) else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        sourceLedger = try index.payload(id: source.artifactID)
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        addChild(reportController)
        reportController.view.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(reportController.view)
        NSLayoutConstraint.activate([
            reportController.view.topAnchor.constraint(equalTo: root.topAnchor),
            reportController.view.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            reportController.view.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            reportController.view.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
    }

    @objc private func exportSources() { LocalMaxxingRuntimeExactExport.run(sourceLedger) }
}

extension LocalMaxxingRuntimeResearchViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["research-report-v1"] ?? []
    }

    var viewerSidebarController: NSViewController? { sourcesController }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(label: "Type", value: "Research report"),
            LocalMaxxingRuntimeInspectorItem(
                label: "Sources",
                value: sourceLedger.record.mediaType
            ),
        ]
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        switch command {
        case .exportSupporting:
            exportSources()
        default:
            reportController.performViewerCommand(command)
        }
    }
}
