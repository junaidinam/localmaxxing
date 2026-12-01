import AppKit
import AVKit
import Foundation
import ImageIO

enum LocalMaxxingRuntimeMediaPolicy {
    static let maximumImagePixels = 64_000_000

    static func imageDimensions(_ data: Data) throws -> (Int, Int) {
        guard let source = CGImageSourceCreateWithData(data as CFData, nil),
              let properties = CGImageSourceCopyPropertiesAtIndex(source, 0, nil) as? [CFString: Any],
              let width = properties[kCGImagePropertyPixelWidth] as? Int,
              let height = properties[kCGImagePropertyPixelHeight] as? Int,
              width > 0, height > 0,
              width <= maximumImagePixels / max(1, height) else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        return (width, height)
    }
}

@MainActor
final class LocalMaxxingRuntimeMediaViewController: NSViewController {
    private let primary: LocalMaxxingRuntimeOutcomePayload

    init(activation: LocalMaxxingRuntimeActivation, index: LocalMaxxingRuntimeOutcomeIndex) throws {
        primary = try index.primaryPayload()
        guard primary.record.mediaType.hasPrefix("image/")
                || primary.record.mediaType.hasPrefix("audio/")
                || primary.record.mediaType.hasPrefix("video/") else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        if primary.record.mediaType.hasPrefix("image/") {
            _ = try LocalMaxxingRuntimeMediaPolicy.imageDimensions(primary.data)
        }
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.black.cgColor
        let content: NSView
        if primary.record.mediaType.hasPrefix("image/") {
            let imageView = NSImageView()
            imageView.imageScaling = .scaleProportionallyUpOrDown
            imageView.imageAlignment = .alignCenter
            imageView.image = NSImage(data: primary.data)
            content = imageView
        } else {
            let player = AVPlayerView()
            player.controlsStyle = .floating
            player.player = AVPlayer(url: primary.url)
            content = player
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
}

extension LocalMaxxingRuntimeMediaViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["media-viewer-v1"] ?? []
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
        case .exportPrimary:
            exportOriginal()
        default:
            NSSound.beep()
        }
    }
}
