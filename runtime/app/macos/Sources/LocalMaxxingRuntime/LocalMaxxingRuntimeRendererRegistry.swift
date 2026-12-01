import AppKit
import CryptoKit
import Foundation

enum LocalMaxxingRuntimeRendererError: Error, Equatable, LocalizedError {
    case unsupportedProfile
    case invalidCache
    case invalidPayload
    case digestMismatch
    case textEncoding

    var errorDescription: String? {
        switch self {
        case .unsupportedProfile:
            return "This outcome needs a newer LocalMaxxing Runtime viewer."
        case .invalidCache:
            return "The prepared outcome cache is invalid."
        case .invalidPayload:
            return "The outcome payload is unavailable or unsafe."
        case .digestMismatch:
            return "The outcome payload no longer matches its verified package."
        case .textEncoding:
            return "The outcome text is not valid UTF-8."
        }
    }
}

struct LocalMaxxingRuntimeOutcomePayload: Equatable, Sendable {
    let record: LocalMaxxingRuntimeActivationArtifact
    let url: URL
    let data: Data
}

final class LocalMaxxingRuntimeOutcomeIndex: @unchecked Sendable {
    static let markerFilename = "outcome-cache.json"
    static let maximumMarkerBytes = 2 * 1_024 * 1_024
    static let maximumPayloadBytes = 32 * 1_024 * 1_024

    let activation: LocalMaxxingRuntimeActivation

    init(activation: LocalMaxxingRuntimeActivation) throws {
        guard activation.isPortableOutcome,
              let artifacts = activation.artifacts,
              !artifacts.isEmpty else {
            throw LocalMaxxingRuntimeRendererError.invalidCache
        }
        self.activation = activation
        let cacheValues = try activation.cacheURL.resourceValues(forKeys: [
            .isDirectoryKey, .isAliasFileKey, .isSymbolicLinkKey,
        ])
        let contentValues = try activation.contentRootURL.resourceValues(forKeys: [
            .isDirectoryKey, .isAliasFileKey, .isSymbolicLinkKey,
        ])
        guard cacheValues.isDirectory == true,
              contentValues.isDirectory == true,
              cacheValues.isAliasFile != true,
              contentValues.isAliasFile != true,
              cacheValues.isSymbolicLink != true,
              contentValues.isSymbolicLink != true else {
            throw LocalMaxxingRuntimeRendererError.invalidCache
        }
        let markerURL = activation.cacheURL.appendingPathComponent(Self.markerFilename)
        let marker = try Self.read(markerURL, maximum: Self.maximumMarkerBytes)
        guard Self.sha256(marker) == activation.cacheManifestSHA256,
              let value = try JSONSerialization.jsonObject(with: marker) as? [String: Any],
              value["artifact_sha256"] as? String == activation.artifactSHA256,
              value["presentation_profile"] as? String == activation.presentationProfile,
              value["primary_artifact_id"] as? String == activation.primaryArtifactID else {
            throw LocalMaxxingRuntimeRendererError.invalidCache
        }
    }

    func payload(id: String) throws -> LocalMaxxingRuntimeOutcomePayload {
        guard let record = activation.artifacts?.first(where: {
            $0.artifactID == id
        }), LocalMaxxingRuntimeActivation.isSafeRelativePath(record.path),
           record.sizeBytes <= Self.maximumPayloadBytes else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        let candidate = activation.contentRootURL.appendingPathComponent(record.path)
        let canonical = candidate.resolvingSymlinksInPath().standardizedFileURL
        let prefix = activation.contentRootURL.path + "/"
        let values = try candidate.resourceValues(forKeys: [
            .fileSizeKey, .isAliasFileKey, .isRegularFileKey, .isSymbolicLinkKey,
        ])
        guard canonical == candidate.standardizedFileURL,
              canonical.path.hasPrefix(prefix),
              values.isRegularFile == true,
              values.isSymbolicLink != true,
              values.isAliasFile != true,
              values.fileSize == record.sizeBytes else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        let data = try Self.read(canonical, maximum: record.sizeBytes)
        guard data.count == record.sizeBytes,
              Self.sha256(data) == record.sha256 else {
            throw LocalMaxxingRuntimeRendererError.digestMismatch
        }
        return LocalMaxxingRuntimeOutcomePayload(record: record, url: canonical, data: data)
    }

    func primaryPayload() throws -> LocalMaxxingRuntimeOutcomePayload {
        guard let primary = activation.primaryArtifactID else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        return try payload(id: primary)
    }

    private static func read(_ url: URL, maximum: Int) throws -> Data {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: maximum + 1) ?? Data()
        guard data.count <= maximum,
              (try handle.read(upToCount: 1) ?? Data()).isEmpty else {
            throw LocalMaxxingRuntimeRendererError.invalidPayload
        }
        return data
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}

enum LocalMaxxingRuntimeRendererRegistry {
    static let supportedProfiles: Set<String> = [
        "reader-v1",
        "document-v1",
        "research-report-v1",
        "data-explorer-v1",
        "media-viewer-v1",
        "collection-v1",
        "artifact-browser-v1",
    ]

    @MainActor
    static func makeSession(
        activation: LocalMaxxingRuntimeActivation
    ) throws -> LocalMaxxingRuntimeRenderSession {
        guard let profile = activation.presentationProfile,
              supportedProfiles.contains(profile) else {
            throw LocalMaxxingRuntimeRendererError.unsupportedProfile
        }
        let index = try LocalMaxxingRuntimeOutcomeIndex(activation: activation)
        switch profile {
        case "reader-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeReaderViewController(
                    activation: activation,
                    index: index
                )
            )
        case "document-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeDocumentViewController(
                    activation: activation,
                    index: index
                )
            )
        case "research-report-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeResearchViewController(
                    activation: activation,
                    index: index
                )
            )
        case "data-explorer-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeDataExplorerViewController(
                    activation: activation,
                    index: index
                )
            )
        case "media-viewer-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeMediaViewController(
                    activation: activation,
                    index: index
                )
            )
        case "collection-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeCollectionViewController(
                    activation: activation,
                    index: index
                )
            )
        case "artifact-browser-v1":
            return session(
                profile: profile,
                controller: try LocalMaxxingRuntimeArtifactBrowserViewController(
                    activation: activation,
                    index: index
                )
            )
        default:
            throw LocalMaxxingRuntimeRendererError.unsupportedProfile
        }
    }

    @MainActor
    static func makeViewController(
        activation: LocalMaxxingRuntimeActivation
    ) throws -> NSViewController {
        try makeSession(activation: activation).contentController
    }

    @MainActor
    private static func session<Controller>(
        profile: String,
        controller: Controller
    ) -> LocalMaxxingRuntimeRenderSession
    where Controller: NSViewController,
          Controller: LocalMaxxingRuntimeViewerCommandHandling
    {
        LocalMaxxingRuntimeRenderSession(
            profile: profile,
            contentController: controller,
            commandHandler: controller
        )
    }
}

@MainActor
final class LocalMaxxingRuntimeArtifactBrowserViewController: NSViewController {
    private let activation: LocalMaxxingRuntimeActivation
    private let primary: LocalMaxxingRuntimeOutcomePayload

    init(
        activation: LocalMaxxingRuntimeActivation,
        index: LocalMaxxingRuntimeOutcomeIndex
    ) throws {
        self.activation = activation
        primary = try index.primaryPayload()
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        root.wantsLayer = true
        root.layer?.backgroundColor = NSColor.windowBackgroundColor.cgColor

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.translatesAutoresizingMaskIntoConstraints = false
        let text = NSTextView()
        text.isEditable = false
        text.isSelectable = true
        text.textContainerInset = NSSize(width: 28, height: 24)
        text.font = .systemFont(ofSize: 16)
        text.string = String(data: primary.data, encoding: .utf8)
            ?? "Preview unavailable. Use Export Original to preserve the verified bytes."
        scroll.documentView = text

        root.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: root.topAnchor),
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 24),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -24),
            scroll.bottomAnchor.constraint(equalTo: root.bottomAnchor, constant: -24),
        ])
        view = root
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

extension LocalMaxxingRuntimeArtifactBrowserViewController: LocalMaxxingRuntimeViewerCommandHandling {
    var viewerCapabilities: Set<LocalMaxxingRuntimeViewerCapability> {
        LocalMaxxingRuntimeViewerProfileContract.capabilities["artifact-browser-v1"] ?? []
    }

    var viewerInspectorItems: [LocalMaxxingRuntimeInspectorItem] {
        [
            LocalMaxxingRuntimeInspectorItem(
                label: "Included artifacts",
                value: String(activation.artifacts?.count ?? 0)
            ),
            LocalMaxxingRuntimeInspectorItem(label: "Preview format", value: primary.record.mediaType),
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
