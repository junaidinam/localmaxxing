import AppKit
import Foundation

struct LocalMaxxingRuntimeReaderChapter: Equatable {
    let title: String
    let range: NSRange
}

struct LocalMaxxingRuntimeReaderDocument {
    let attributedText: NSAttributedString
    let chapters: [LocalMaxxingRuntimeReaderChapter]

    static func parse(_ data: Data) throws -> LocalMaxxingRuntimeReaderDocument {
        guard let source = String(data: data, encoding: .utf8) else {
            throw LocalMaxxingRuntimeRendererError.textEncoding
        }
        let output = NSMutableAttributedString(string: "")
        var chapters: [LocalMaxxingRuntimeReaderChapter] = []
        let bodyFont = NSFont.systemFont(ofSize: 18, weight: .regular)
        let bodyStyle = NSMutableParagraphStyle()
        bodyStyle.lineSpacing = 7
        bodyStyle.paragraphSpacing = 12
        bodyStyle.firstLineHeadIndent = 18

        for rawLine in source.components(separatedBy: .newlines) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            let headingLevel = trimmed.prefix(while: { $0 == "#" }).count
            let isHeading = headingLevel > 0
                && headingLevel <= 6
                && trimmed.dropFirst(headingLevel).first == " "
            let cleaned: String
            if isHeading {
                cleaned = cleanInline(String(trimmed.dropFirst(headingLevel + 1)))
            } else {
                cleaned = cleanInline(trimmed.hasPrefix("> ") ? String(trimmed.dropFirst(2)) : trimmed)
            }
            let start = output.length
            if cleaned.isEmpty {
                output.append(NSAttributedString(string: "\n"))
                continue
            }
            let style = bodyStyle.mutableCopy() as! NSMutableParagraphStyle
            let font: NSFont
            if isHeading {
                let sizes: [CGFloat] = [34, 28, 23, 20, 18, 17]
                font = .systemFont(ofSize: sizes[headingLevel - 1], weight: headingLevel <= 2 ? .bold : .semibold)
                style.firstLineHeadIndent = 0
                style.paragraphSpacingBefore = headingLevel == 1 ? 26 : 18
                style.paragraphSpacing = 10
            } else {
                font = bodyFont
            }
            output.append(
                NSAttributedString(
                    string: cleaned + "\n",
                    attributes: [
                        .font: font,
                        .foregroundColor: NSColor.labelColor,
                        .paragraphStyle: style,
                    ]
                )
            )
            if isHeading {
                chapters.append(
                    LocalMaxxingRuntimeReaderChapter(
                        title: cleaned,
                        range: NSRange(location: start, length: max(1, cleaned.utf16.count))
                    )
                )
            }
        }
        if output.length == 0 {
            output.append(
                NSAttributedString(
                    string: "This manuscript is empty.",
                    attributes: [.font: bodyFont, .foregroundColor: NSColor.secondaryLabelColor]
                )
            )
        }
        return LocalMaxxingRuntimeReaderDocument(
            attributedText: output.copy() as! NSAttributedString,
            chapters: chapters
        )
    }

    private static func cleanInline(_ value: String) -> String {
        var output = value
        for marker in ["**", "__", "*", "_", "`"] {
            output = output.replacingOccurrences(of: marker, with: "")
        }
        if let expression = try? NSRegularExpression(
            pattern: #"\[([^\]]+)\]\([^\)]+\)"#
        ) {
            let range = NSRange(output.startIndex..<output.endIndex, in: output)
            output = expression.stringByReplacingMatches(
                in: output, range: range, withTemplate: "$1"
            )
        }
        return output
    }

    static func searchRange(
        in text: String,
        query: String,
        after location: Int
    ) -> NSRange? {
        guard !query.isEmpty else { return nil }
        let source = text as NSString
        let start = min(max(0, location), source.length)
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
        return range.location == NSNotFound ? nil : range
    }
}

@MainActor
final class LocalMaxxingRuntimeReaderViewController:
    NSViewController, NSTableViewDataSource, NSTableViewDelegate, NSSearchFieldDelegate
{
    private let activation: LocalMaxxingRuntimeActivation
    private let primary: LocalMaxxingRuntimeOutcomePayload
    private let document: LocalMaxxingRuntimeReaderDocument
    private let textView = NSTextView()
    private let chapterTable = NSTableView()
    private let progress = NSProgressIndicator()
    private let scrollView = NSScrollView()
    private var fontScale: CGFloat = 1

    private lazy var chapterSidebarController: NSViewController = {
        let chapterScroll = NSScrollView()
        chapterScroll.hasVerticalScroller = true
        chapterScroll.drawsBackground = true
        chapterScroll.backgroundColor = .controlBackgroundColor
        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("chapter"))
        column.title = "Contents"
        chapterTable.addTableColumn(column)
        chapterTable.headerView = nil
        chapterTable.rowHeight = 34
        chapterTable.intercellSpacing = NSSize(width: 0, height: 2)
        chapterTable.dataSource = self
        chapterTable.delegate = self
        chapterTable.focusRingType = .none
        chapterTable.setAccessibilityLabel("Book contents")
        chapterScroll.documentView = chapterTable
        let controller = NSViewController()
        controller.view = chapterScroll
        return controller
    }()

    private var stateKey: String {
        LocalMaxxingRuntimePresentationState.anchorKey(
            appID: activation.appID,
            artifactSHA256: activation.artifactSHA256,
            component: "reader"
        )
    }

    init(
        activation: LocalMaxxingRuntimeActivation,
        index: LocalMaxxingRuntimeOutcomeIndex
    ) throws {
        self.activation = activation
        primary = try index.primaryPayload()
        guard primary.record.mediaType == "text/markdown"
                || primary.record.mediaType == "text/plain" else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        document = try LocalMaxxingRuntimeReaderDocument.parse(primary.data)
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor

        scrollView.hasVerticalScroller = true
        scrollView.drawsBackground = true
        scrollView.translatesAutoresizingMaskIntoConstraints = false
        scrollView.contentView.postsBoundsChangedNotifications = true
        textView.isEditable = false
        textView.isSelectable = true
        textView.isRichText = true
        textView.usesFindBar = true
        textView.isAutomaticSpellingCorrectionEnabled = false
        textView.textContainerInset = NSSize(width: 58, height: 44)
        textView.textStorage?.setAttributedString(document.attributedText)
        textView.textContainer?.widthTracksTextView = true
        textView.textContainer?.containerSize = NSSize(
            width: 760,
            height: CGFloat.greatestFiniteMagnitude
        )
        textView.setAccessibilityLabel(activation.name)
        scrollView.documentView = textView

        progress.isIndeterminate = false
        progress.minValue = 0
        progress.maxValue = 1
        progress.doubleValue = 0
        progress.style = .bar
        progress.controlSize = .small
        progress.translatesAutoresizingMaskIntoConstraints = false
        progress.toolTip = "Reading progress"

        [scrollView, progress].forEach(root.addSubview)
        NSLayoutConstraint.activate([
            scrollView.topAnchor.constraint(equalTo: root.topAnchor),
            scrollView.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scrollView.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scrollView.bottomAnchor.constraint(equalTo: progress.topAnchor),
            progress.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            progress.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            progress.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            progress.heightAnchor.constraint(equalToConstant: 3),
        ])
        view = root

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(scrollBoundsDidChange),
            name: NSView.boundsDidChangeNotification,
            object: scrollView.contentView
        )
        applyTheme(index: 0)
        restoreReadingPosition()
    }

    override func viewDidAppear() {
        super.viewDidAppear()
        textView.window?.makeFirstResponder(textView)
    }

    func numberOfRows(in tableView: NSTableView) -> Int { document.chapters.count }

    func tableView(
        _ tableView: NSTableView,
        viewFor tableColumn: NSTableColumn?,
        row: Int
    ) -> NSView? {
        let field = NSTextField(labelWithString: document.chapters[row].title)
        field.lineBreakMode = .byTruncatingTail
        field.font = .systemFont(ofSize: 13, weight: .medium)
        field.toolTip = document.chapters[row].title
        return field
    }

    func tableViewSelectionDidChange(_ notification: Notification) {
        let row = chapterTable.selectedRow
        guard row >= 0, row < document.chapters.count else { return }
        textView.scrollRangeToVisible(document.chapters[row].range)
        textView.setSelectedRange(document.chapters[row].range)
    }

    @objc private func makeTextSmaller() {
        fontScale = max(0.75, fontScale - 0.1)
        applyFontScale()
    }

    @objc private func makeTextLarger() {
        fontScale = min(1.7, fontScale + 0.1)
        applyFontScale()
    }

    private func applyFontScale() {
        guard let storage = textView.textStorage else { return }
        storage.beginEditing()
        storage.enumerateAttribute(.font, in: NSRange(location: 0, length: storage.length)) {
            value, range, _ in
            guard let font = value as? NSFont else { return }
            let descriptor = font.fontDescriptor
            if let scaled = NSFont(descriptor: descriptor, size: font.pointSize * fontScale) {
                storage.addAttribute(.font, value: scaled, range: range)
            }
        }
        storage.endEditing()
        fontScale = 1
    }

    @objc private func changeTheme(_ sender: NSPopUpButton) {
        applyTheme(index: sender.indexOfSelectedItem)
    }

    private func applyTheme(index: Int) {
        let background: NSColor
        let foreground: NSColor
        switch index {
        case 1:
            background = NSColor(calibratedWhite: 0.98, alpha: 1)
            foreground = NSColor(calibratedWhite: 0.12, alpha: 1)
        case 2:
            background = NSColor(calibratedRed: 0.96, green: 0.91, blue: 0.79, alpha: 1)
            foreground = NSColor(calibratedRed: 0.24, green: 0.18, blue: 0.11, alpha: 1)
        case 3:
            background = NSColor(calibratedWhite: 0.10, alpha: 1)
            foreground = NSColor(calibratedWhite: 0.88, alpha: 1)
        default:
            background = .textBackgroundColor
            foreground = .textColor
        }
        textView.backgroundColor = background
        textView.textColor = foreground
        textView.textStorage?.addAttribute(
            .foregroundColor,
            value: foreground,
            range: NSRange(location: 0, length: textView.string.utf16.count)
        )
    }

    private func findNext(query: String) {
        let location = textView.selectedRange().location + textView.selectedRange().length
        guard let range = LocalMaxxingRuntimeReaderDocument.searchRange(
            in: textView.string,
            query: query,
            after: location
        ) else {
            NSSound.beep()
            return
        }
        textView.setSelectedRange(range)
        textView.scrollRangeToVisible(range)
        textView.window?.makeFirstResponder(textView)
    }

    @objc private func addBookmark() {
        let location = textView.selectedRange().location
        var bookmarks = UserDefaults.standard.array(forKey: stateKey + ".bookmarks") as? [Int] ?? []
        if !bookmarks.contains(location) {
            bookmarks.append(location)
            bookmarks.sort()
            UserDefaults.standard.set(bookmarks, forKey: stateKey + ".bookmarks")
        }
    }

    private func updateReadingProgress() {
        let documentHeight = max(1, textView.bounds.height)
        let viewport = scrollView.contentView.bounds
        let value = min(1, max(0, viewport.origin.y / max(1, documentHeight - viewport.height)))
        progress.doubleValue = value
        UserDefaults.standard.set(value, forKey: stateKey + ".progress")
    }

    @objc private func scrollBoundsDidChange() {
        updateReadingProgress()
    }

    private func restoreReadingPosition() {
        let value = UserDefaults.standard.double(forKey: stateKey + ".progress")
        guard value > 0 else { return }
        view.layoutSubtreeIfNeeded()
        let documentHeight = max(1, textView.bounds.height)
        let viewport = scrollView.contentView.bounds
        scrollView.contentView.scroll(
            to: NSPoint(x: 0, y: value * max(1, documentHeight - viewport.height))
        )
        scrollView.reflectScrolledClipView(scrollView.contentView)
    }

    @objc private func exportOriginal() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = primary.url.lastPathComponent
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        do {
            try? FileManager.default.removeItem(at: destination)
            try FileManager.default.copyItem(at: primary.url, to: destination)
        } catch {
            NSApp.presentError(error)
        }
    }
}

extension LocalMaxxingRuntimeReaderViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["reader-v1"] ?? []
    }

    var viewerSidebarController: NSViewController? {
        document.chapters.isEmpty ? nil : chapterSidebarController
    }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(
                label: "Format",
                value: primary.record.mediaType
            ),
            LocalMaxxingRuntimeInspectorItem(
                label: "Chapters",
                value: String(document.chapters.count)
            ),
        ]
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        switch command {
        case .search(let query):
            findNext(query: query)
        case .zoomIn:
            makeTextLarger()
        case .zoomOut:
            makeTextSmaller()
        case .readingTheme(let index):
            applyTheme(index: index)
        case .bookmark:
            addBookmark()
        case .exportPrimary:
            exportOriginal()
        default:
            NSSound.beep()
        }
    }
}
