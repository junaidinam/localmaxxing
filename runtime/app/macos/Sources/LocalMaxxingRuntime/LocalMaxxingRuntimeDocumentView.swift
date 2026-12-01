import AppKit
import Foundation
import PDFKit

enum LocalMaxxingRuntimeDocumentModel {
    static let textMediaTypes: Set<String> = ["text/markdown", "text/plain", "text/html"]

    static func safeText(_ payload: LocalMaxxingRuntimeOutcomePayload) throws -> NSAttributedString {
        guard textMediaTypes.contains(payload.record.mediaType),
              let source = String(data: payload.data, encoding: .utf8) else {
            throw LocalMaxxingRuntimeRendererError.textEncoding
        }
        if payload.record.mediaType == "text/markdown" {
            return try LocalMaxxingRuntimeReaderDocument.parse(payload.data).attributedText
        }
        let value = payload.record.mediaType == "text/html" ? stripHTML(source) : source
        let style = NSMutableParagraphStyle()
        style.lineSpacing = 6
        style.paragraphSpacing = 10
        return NSAttributedString(
            string: value,
            attributes: [
                .font: NSFont.systemFont(ofSize: 17),
                .foregroundColor: NSColor.labelColor,
                .paragraphStyle: style,
            ]
        )
    }

    static func stripHTML(_ source: String) -> String {
        var value = source
        for pattern in [
            #"(?is)<(script|style|iframe|object|embed)[^>]*>.*?</\1>"#,
            #"(?is)<!--.*?-->"#,
            #"(?i)<br\s*/?>|</p>|</div>|</h[1-6]>|</li>"#,
            #"(?s)<[^>]+>"#,
        ] {
            guard let expression = try? NSRegularExpression(pattern: pattern) else { continue }
            let range = NSRange(value.startIndex..<value.endIndex, in: value)
            let replacement = pattern.contains("br") ? "\n" : ""
            value = expression.stringByReplacingMatches(in: value, range: range, withTemplate: replacement)
        }
        return value
            .replacingOccurrences(of: "&nbsp;", with: " ")
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
}

enum LocalMaxxingRuntimeExactExport {
    @MainActor
    static func run(_ payload: LocalMaxxingRuntimeOutcomePayload) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = payload.url.lastPathComponent
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        do {
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            try FileManager.default.copyItem(at: payload.url, to: destination)
        } catch {
            NSApp.presentError(error)
        }
    }
}

@MainActor
final class LocalMaxxingRuntimeDocumentViewController: NSViewController {
    private let activation: LocalMaxxingRuntimeActivation
    private let primary: LocalMaxxingRuntimeOutcomePayload
    private var pdfView: PDFView?
    private var textView: NSTextView?

    init(activation: LocalMaxxingRuntimeActivation, index: LocalMaxxingRuntimeOutcomeIndex) throws {
        self.activation = activation
        primary = try index.primaryPayload()
        guard LocalMaxxingRuntimeDocumentModel.textMediaTypes.contains(primary.record.mediaType)
                || primary.record.mediaType == "application/pdf" else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor
        let content: NSView
        if primary.record.mediaType == "application/pdf" {
            let pdf = PDFView()
            pdf.autoScales = true
            pdf.displayMode = .singlePageContinuous
            pdf.document = PDFDocument(data: primary.data)
            pdf.setAccessibilityLabel(activation.name)
            pdfView = pdf
            content = pdf
        } else {
            let scroll = NSScrollView()
            scroll.hasVerticalScroller = true
            let text = NSTextView()
            text.isEditable = false
            text.isSelectable = true
            text.usesFindBar = true
            text.textContainerInset = NSSize(width: 48, height: 36)
            text.textStorage?.setAttributedString(
                (try? LocalMaxxingRuntimeDocumentModel.safeText(primary))
                    ?? NSAttributedString(string: "Preview unavailable.")
            )
            text.setAccessibilityLabel(activation.name)
            textView = text
            scroll.documentView = text
            content = scroll
        }
        content.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(content)
        NSLayoutConstraint.activate([
            content.topAnchor.constraint(equalTo: root.topAnchor),
            content.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            content.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            content.bottomAnchor.constraint(equalTo: root.bottomAnchor),
        ])
        view = root
    }

    @objc private func exportOriginal() { LocalMaxxingRuntimeExactExport.run(primary) }

    private func findNext(_ query: String) {
        guard !query.isEmpty else { return }
        if let pdfView, let selection = pdfView.document?.findString(
            query,
            withOptions: [.caseInsensitive]
        ).first {
            pdfView.setCurrentSelection(selection, animate: true)
            pdfView.go(to: selection)
            return
        }
        guard let textView else {
            NSSound.beep()
            return
        }
        let source = textView.string as NSString
        let current = textView.selectedRange()
        let start = min(source.length, current.location + current.length)
        var range = source.range(
            of: query,
            options: [.caseInsensitive, .diacriticInsensitive],
            range: NSRange(location: start, length: source.length - start)
        )
        if range.location == NSNotFound && start > 0 {
            range = source.range(
                of: query,
                options: [.caseInsensitive, .diacriticInsensitive],
                range: NSRange(location: 0, length: start)
            )
        }
        guard range.location != NSNotFound else {
            NSSound.beep()
            return
        }
        textView.setSelectedRange(range)
        textView.scrollRangeToVisible(range)
    }

    private func changeZoom(by factor: CGFloat) {
        if let pdfView {
            if factor > 1 { pdfView.zoomIn(nil) } else { pdfView.zoomOut(nil) }
            return
        }
        guard let storage = textView?.textStorage else { return }
        storage.beginEditing()
        storage.enumerateAttribute(.font, in: NSRange(location: 0, length: storage.length)) {
            value, range, _ in
            guard let font = value as? NSFont,
                  let resized = NSFont(
                    descriptor: font.fontDescriptor,
                    size: min(42, max(10, font.pointSize * factor))
                  ) else { return }
            storage.addAttribute(.font, value: resized, range: range)
        }
        storage.endEditing()
    }
}

extension LocalMaxxingRuntimeDocumentViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["document-v1"] ?? []
    }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(label: "Format", value: primary.record.mediaType),
            LocalMaxxingRuntimeInspectorItem(
                label: "Size",
                value: ByteCountFormatter.string(
                    fromByteCount: Int64(primary.data.count),
                    countStyle: .file
                )
            ),
        ]
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        switch command {
        case .search(let query):
            findNext(query)
        case .zoomIn:
            changeZoom(by: 1.12)
        case .zoomOut:
            changeZoom(by: 0.88)
        case .exportPrimary:
            exportOriginal()
        default:
            NSSound.beep()
        }
    }
}
