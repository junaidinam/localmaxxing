import AppKit
import CoreServices
import CryptoKit
import Darwin
import Foundation
import Security
import WebKit

enum LocalMaxxingRuntimeIdentity {
    static let bundleIdentifier = "ai.localmaxxing.runtime"
    static let defaultsDomain = "ai.localmaxxing.runtime"
    static let applicationSupportRoot = "LocalMaxxing Runtime"
    static let cacheRoot = "LocalMaxxing Runtime"
    static let logRoot = "LocalMaxxing Runtime"
    static let updateChannel = "runtime"
    static let documentExtension = "lmxapp"
    static let canonicalDocumentType = "ai.localmaxxing.lmxapp"
}

enum LocalMaxxingRuntimeDocumentError: Error, Equatable, LocalizedError, CustomNSError {
    case unsupportedExtension
    case unavailable
    case symbolicLink
    case storageCapacity

    static var errorDomain: String { "ai.localmaxxing.runtime.document" }
    var errorCode: Int {
        switch self { case .unsupportedExtension: return 1001; case .unavailable: return 1002; case .symbolicLink: return 1003; case .storageCapacity: return 1004 }
    }
    var errorDescription: String? {
        switch self {
        case .unsupportedExtension: return "Runtime opens .lmxapp files. This item is not an application package."
        case .unavailable: return "The application package is missing or cannot be read."
        case .symbolicLink: return "Open the original .lmxapp file instead of a symbolic link."
        case .storageCapacity: return "Runtime storage is full or this package exceeds the staging limit. Existing application data has been preserved."
        }
    }
    var recoverySuggestion: String? { "Open the application's .lmxapp from Studio's Output page." }
    var errorUserInfo: [String: Any] { [NSLocalizedDescriptionKey: errorDescription ?? "Cannot open application", NSLocalizedRecoverySuggestionErrorKey: recoverySuggestion ?? ""] }
}

struct LocalMaxxingRuntimeDocumentRequest: Equatable {
    let url: URL

    init(url: URL) throws {
        let candidate = url.standardizedFileURL
        guard candidate.pathExtension.lowercased()
                == LocalMaxxingRuntimeIdentity.documentExtension else {
            throw LocalMaxxingRuntimeDocumentError.unsupportedExtension
        }
        let values: URLResourceValues
        do {
            values = try candidate.resourceValues(
                forKeys: [.isRegularFileKey, .isSymbolicLinkKey]
            )
        } catch {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        guard values.isSymbolicLink != true else {
            throw LocalMaxxingRuntimeDocumentError.symbolicLink
        }
        guard values.isRegularFile == true else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        self.url = candidate
    }
}

enum LocalMaxxingRuntimeSandboxError: String, Error, Equatable, LocalizedError {
    case sandboxMissing = "runtime_sandbox_unproven"
    case documentGrantMissing = "runtime_document_grant_missing"
    case forbiddenEntitlement = "runtime_sandbox_entitlements_invalid"

    var errorDescription: String? { rawValue }
}

enum LocalMaxxingRuntimeSandboxAttestation {
    static let required: [String: Bool] = [
        "com.apple.security.app-sandbox": true,
        "com.apple.security.files.user-selected.read-write": true,
        "com.apple.security.files.bookmarks.app-scope": true,
        // WKWebView launches a NetworkProcess even for the Runtime's offline,
        // custom-scheme documents. Generated content is still denied network
        // access by the resource, navigation, CSP, and page-world guards.
        "com.apple.security.network.client": true,
    ]
    static let forbidden = [
        "com.apple.security.network.server",
        "com.apple.security.get-task-allow",
        "com.apple.security.inherit",
    ]

    static func validate(_ values: [String: Any]) throws {
        guard required.allSatisfy({ key, expected in
            values[key] as? Bool == expected
        }) else {
            throw LocalMaxxingRuntimeSandboxError.sandboxMissing
        }
        if values["com.apple.security.network.server"] != nil
            || values["com.apple.security.get-task-allow"] != nil
            || values["com.apple.security.inherit"] != nil {
            throw LocalMaxxingRuntimeSandboxError.forbiddenEntitlement
        }
    }

    static func validateCurrentProcess() throws {
        guard let task = SecTaskCreateFromSelf(nil) else {
            throw LocalMaxxingRuntimeSandboxError.sandboxMissing
        }
        var values: [String: Any] = [:]
        for key in Array(required.keys) + forbidden {
            if let value = SecTaskCopyValueForEntitlement(
                task,
                key as CFString,
                nil
            ) {
                values[key] = value
            }
        }
        try validate(values)
    }
}

enum LocalMaxxingRuntimeDocumentStager {
    static func stage(
        _ request: LocalMaxxingRuntimeDocumentRequest,
        rootURL: URL? = nil
    ) throws -> LocalMaxxingRuntimeDocumentRequest {
        let manager = FileManager.default
        let base = try rootURL ?? LocalMaxxingRuntimeStorage.directory("runs/localmaxxing/runtime/staged-documents")
        do {
            try manager.createDirectory(
                at: base,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw CocoaError(.fileWriteNoPermission, userInfo: [
                NSLocalizedDescriptionKey: "Runtime could not create its application staging directory in the selected storage folder.",
                NSUnderlyingErrorKey: error
            ])
        }
        let canonicalBase = base.resolvingSymlinksInPath().standardizedFileURL
        guard canonicalBase == base.standardizedFileURL else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        let lockPath = canonicalBase.appendingPathComponent(".admission.lock").path
        let lockFD = Darwin.open(lockPath, O_RDWR | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR)
        guard lockFD >= 0 else { throw LocalMaxxingRuntimeDocumentError.unavailable }
        defer { Darwin.close(lockFD) }
        guard localMaxxingRuntimeFlock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        let input = try FileHandle(forReadingFrom: request.url)
        defer { try? input.close() }
        var before = stat()
        guard Darwin.fstat(input.fileDescriptor, &before) == 0,
              (before.st_mode & S_IFMT) == S_IFREG,
              before.st_size >= 0, before.st_size <= 64 * 1024 * 1024 else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        var stagedBytes: Int64 = 0
        for child in try manager.contentsOfDirectory(at: canonicalBase, includingPropertiesForKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey]) {
            let values = try child.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true, values.isRegularFile == true else {
                throw LocalMaxxingRuntimeDocumentError.unavailable
            }
            stagedBytes += Int64(values.fileSize ?? 0)
        }
        let free = (try manager.attributesOfFileSystem(forPath: canonicalBase.path)[.systemFreeSize] as? NSNumber)?.int64Value ?? 0
        guard stagedBytes + before.st_size <= 512 * 1024 * 1024,
              free - before.st_size >= 2 * 1024 * 1024 * 1024 else {
            throw LocalMaxxingRuntimeDocumentError.storageCapacity
        }
        let reservation = try rootURL == nil ? LocalMaxxingRuntimeStorageReservation(
            root: LocalMaxxingRuntimeStorage.root(), bytes: before.st_size) : nil
        defer { reservation?.close() }
        let temporary = canonicalBase.appendingPathComponent(
            ".stage-\(UUID().uuidString).lmxapp"
        )
        guard manager.createFile(
            atPath: temporary.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        defer { try? manager.removeItem(at: temporary) }
        let output = try FileHandle(forWritingTo: temporary)
        var hasher = SHA256()
        var total: Int64 = 0
        do {
            while let data = try input.read(upToCount: 1024 * 1024), !data.isEmpty {
                try reservation?.check()
                hasher.update(data: data)
                total += Int64(data.count)
                guard total <= before.st_size else { throw LocalMaxxingRuntimeDocumentError.unavailable }
                try output.write(contentsOf: data)
            }
            try output.synchronize()
            try output.close()
        } catch {
            try? output.close()
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        var after = stat()
        guard Darwin.fstat(input.fileDescriptor, &after) == 0,
              before.st_dev == after.st_dev,
              before.st_ino == after.st_ino,
              before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              total == before.st_size else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        let digest = hasher.finalize().map {
            String(format: "%02x", $0)
        }.joined()
        let staged = canonicalBase.appendingPathComponent("\(digest).lmxapp")
        try reservation?.check()
        guard Darwin.rename(temporary.path, staged.path) == 0 else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        guard Darwin.chmod(staged.path, S_IRUSR | S_IWUSR) == 0 else {
            throw LocalMaxxingRuntimeDocumentError.unavailable
        }
        return try LocalMaxxingRuntimeDocumentRequest(url: staged)
    }
}

@main
enum LocalMaxxingRuntimeApp {
    @MainActor
    static func main() {
        do {
            try LocalMaxxingRuntimeSandboxAttestation.validateCurrentProcess()
        } catch {
            let message = "LocalMaxxing Runtime refused to start: \(error.localizedDescription)\n"
            FileHandle.standardError.write(Data(message.utf8))
            Darwin.exit(78)
        }
        let arguments = Array(CommandLine.arguments.dropFirst())
        if ["--document-handler-status", "--repair-document-handler"].contains(arguments.first ?? "") {
            guard arguments.count == 2, arguments[1].hasPrefix("/"),
                  URL(fileURLWithPath: arguments[1]).pathExtension.lowercased() == "lmxapp" else {
                Darwin.exit(64)
            }
            let bundle = Bundle.main
            var repairStatus: Int32 = 0
            if arguments[0] == "--repair-document-handler" {
                guard bundle.object(forInfoDictionaryKey: "LMXDiagnosticBuild") as? Bool != true,
                      bundle.object(forInfoDictionaryKey: "LMXBuildID") as? String != nil,
                      bundle.bundleIdentifier == LocalMaxxingRuntimeIdentity.bundleIdentifier else {
                    Darwin.exit(78)
                }
                repairStatus = LSRegisterURL(bundle.bundleURL as CFURL, true)
                if repairStatus == 0 {
                    repairStatus = LSSetDefaultRoleHandlerForContentType(
                        "ai.localmaxxing.lmxapp" as CFString, .all,
                        LocalMaxxingRuntimeIdentity.bundleIdentifier as CFString)
                }
            }
            let selected = NSWorkspace.shared.urlForApplication(toOpen: URL(fileURLWithPath: arguments[1]))
            let facts: [String: Any] = [
                "version": 1, "consumer_bundle": bundle.bundleURL.path,
                "build_id": bundle.object(forInfoDictionaryKey: "LMXBuildID") as? String ?? "legacy-unidentified",
                "build_number": bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "unknown",
                "default_handler": selected?.path ?? "unavailable",
                "matches_consumer": selected?.standardizedFileURL == bundle.bundleURL.standardizedFileURL,
                "repair_status": repairStatus, "native_use_proven": false,
            ]
            if let data = try? JSONSerialization.data(withJSONObject: facts, options: .sortedKeys) {
                FileHandle.standardOutput.write(data + Data([10]))
            }
            Darwin.exit(repairStatus == 0 ? 0 : 1)
        }
        if arguments.first == LocalMaxxingRuntimeDependencyProbe.command {
            let result = LocalMaxxingRuntimeDependencyProbe.run(
                arguments: arguments, bundleURL: Bundle.main.bundleURL
            )
            if result.exitCode == 0 {
                FileHandle.standardOutput.write(result.output)
            } else {
                FileHandle.standardError.write(Data("runtime_dependency_host_probe_failed: exit=\(result.exitCode)\n".utf8))
            }
            Darwin.exit(result.exitCode)
        }
        let application = NSApplication.shared
        application.setActivationPolicy(
            LocalMaxxingRuntimeLaunchProbe.runsInBackground(arguments)
                ? .prohibited : .regular
        )
        let delegate = LocalMaxxingRuntimeDelegate()
        application.delegate = delegate
        withExtendedLifetime(delegate) {
            application.run()
        }
    }
}

@MainActor
final class LocalMaxxingRuntimeDelegate: NSObject, NSApplicationDelegate {
    private var windows: [URL: LocalMaxxingRuntimeWindowController] = [:]
    private var documentIdentities: [URL: String] = [:]
    private let activationClient = LocalMaxxingRuntimeActivationClient()
    private var launchProbe: LocalMaxxingRuntimeLaunchProbe?
    private var activeUseDocuments: [URL: String] = [:]
    private var useFailureReasons: [String: String] = [:]
    private var useFailureStages: [URL: String] = [:]
    private var scopedResources: [URL: Bool] = [:]
    private var launchProbeConfigurationAttempted = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NotificationCenter.default.addObserver(self, selector: #selector(windowClosed(_:)), name: NSWindow.willCloseNotification, object: nil)
        LocalMaxxingRuntimeMenu.install()
        let arguments = Array(ProcessInfo.processInfo.arguments.dropFirst())
        guard configureLaunchProbe(arguments: arguments) else {
            NSApplication.shared.terminate(nil)
            return
        }
        for controlURL in launchProbe?.controlResourceURLs ?? [] {
            retainSecurityScope(controlURL)
        }
        let documents = LocalMaxxingRuntimeLaunchProbe.documentArguments(
            arguments
        )
        openDocuments(documents.map { URL(fileURLWithPath: $0) })
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        guard configureLaunchProbe(
            arguments: Array(ProcessInfo.processInfo.arguments.dropFirst())
        ) else {
            application.terminate(nil)
            return
        }
        let normalized = urls.map(\.standardizedFileURL)
        let controls = launchProbe?.controlResourceURLs ?? []
        for url in normalized where controls.contains(url) {
            retainSecurityScope(url)
        }
        let documents = normalized.filter { !controls.contains($0) }
        openDocuments(LocalMaxxingRuntimeLaunchProbe.admittedDocuments(
            documents,
            arguments: Array(ProcessInfo.processInfo.arguments.dropFirst()),
            proving: launchProbe?.useRequest != nil
        ))
    }

    private func openDocuments(_ urls: [URL]) {
        guard !urls.isEmpty else { return }
        do {
            try LocalMaxxingRuntimeStorage.ensureSelected(interactive: launchProbe == nil)
        } catch {
            documentDidFail(error, documentURL: urls[0])
            return
        }
        for url in urls.map(\.standardizedFileURL) {
            if url == (try? LocalMaxxingRuntimeStorage.root()) {
                retainSecurityScope(url)
                continue
            }
            retainSecurityScope(url)
            do {
                show(try LocalMaxxingRuntimeDocumentRequest(url: url))
            } catch {
                if launchProbe?.useRequest != nil || launchProbe?.requestedProofPath != nil {
                    documentDidFail(error, documentURL: url)
                } else {
                    NSApplication.shared.presentError(error)
                }
            }
        }
    }

    private func show(_ request: LocalMaxxingRuntimeDocumentRequest) {
        let background = launchProbe?.runsInBackground == true
        if let existing = windows[request.url] {
            if !existing.loadedArtifactSHA256.isEmpty,
               let bytes = try? Data(contentsOf: request.url, options: .mappedIfSafe),
               SHA256.hash(data: bytes).map({ String(format: "%02x", $0) }).joined()
                    != existing.loadedArtifactSHA256 {
                if background {
                    documentDidFail(LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid,
                                    documentURL: request.url)
                    return
                }
                // The existing document may contain unsaved edits. A deliberate
                // reopen offers the current package without replacing that view.
                let alert = NSAlert()
                alert.messageText = "A newer application version is available"
                alert.informativeText = "Open the current package in another Runtime window. Your existing window and saved records are preserved."
                alert.addButton(withTitle: "Open current version")
                alert.addButton(withTitle: "Keep existing window")
                if alert.runModal() == .alertFirstButtonReturn {
                    let configuration = NSWorkspace.OpenConfiguration()
                    configuration.createsNewApplicationInstance = true
                    configuration.arguments = [request.url.path]
                    NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL,
                        configuration: configuration) { _, error in
                            if let error {
                                DispatchQueue.main.async { NSApplication.shared.presentError(error) }
                            }
                        }
                }
            }
            if !background { existing.window?.makeKeyAndOrderFront(nil) }
            return
        }
        let controller = LocalMaxxingRuntimeWindowController(
            request: request,
            onReady: { [weak self] activation in
                self?.documentDidBecomeReady(
                    activation,
                    documentURL: request.url
                )
            },
            onFailure: { [weak self] error in
                self?.documentDidFail(error, documentURL: request.url)
            }
        )
        windows[request.url] = controller
        controller.showPreparing(background: background)
        Task {
            do {
                useFailureStages[request.url] = "document_staging"
                let stagedRequest = try LocalMaxxingRuntimeDocumentStager.stage(request)
                useFailureStages[request.url] = "activation_preparation"
                let activation = try await activationClient.prepare(stagedRequest)
                useFailureStages[request.url] = "plan_loading"
                let usePlan: LocalMaxxingRuntimeUsePlan?
                if let useRequest = launchProbe?.useRequest {
                    usePlan = try LocalMaxxingRuntimeUsePlan.load(
                        request: useRequest,
                        activation: activation,
                        runtimeBuildSHA256:
                            try LocalMaxxingRuntimeUseExecutor.runtimeBuildSHA256()
                    )
                } else {
                    usePlan = nil
                }
                useFailureStages[request.url] = "controller_installation"
                try controller.install(
                    activation,
                    stagedArtifactURL: stagedRequest.url,
                    usePlan: usePlan,
                    usePhase: launchProbe?.useRequest?.phase,
                    noninteractive: launchProbe?.requestedProofPath != nil || usePlan != nil,
                    pythonQualificationMode:
                        launchProbe?.pythonQualificationProof == true
                )
                useFailureStages[request.url] = "navigation"
            } catch {
                controller.showFailure(error)
                documentDidFail(error, documentURL: request.url)
            }
        }
        if !background { NSApp.activate(ignoringOtherApps: true) }
    }

    @objc private func windowClosed(_ notification: Notification) {
        guard let window = notification.object as? NSWindow else { return }
        for (url, controller) in Array(windows) where controller.window === window {
            controller.stopPythonSession()
            windows.removeValue(forKey: url)
            documentIdentities.removeValue(forKey: url)
            activeUseDocuments.removeValue(forKey: url)
            if scopedResources.removeValue(forKey: url) == true { url.stopAccessingSecurityScopedResource() }
        }
    }

    private func documentDidBecomeReady(
        _ activation: LocalMaxxingRuntimeActivation,
        documentURL: URL
    ) {
        let publisher = activation.staticRecords?.publisherIdentitySHA256 ?? "static"
        let identity = publisher + ":" + activation.appID
        documentIdentities[documentURL] = identity
        if launchProbe == nil {
            // Promote only after the replacement revision is actually ready.
            for (url, oldIdentity) in Array(documentIdentities) where url != documentURL && oldIdentity == identity {
                windows[url]?.close()
            }
        }
        guard let launchProbe else {
            return
        }
        if launchProbe.requestedProofPath != nil {
            do {
                _ = try launchProbe.recordReady(
                    activation: activation,
                    generatedWindowCount: windows.count
                )
            } catch {
                reportProbeError(error)
                return
            }
        }
        if let useRequest = launchProbe.useRequest {
            beginUse(
                request: useRequest,
                activation: activation,
                documentURL: documentURL,
                launchProbe: launchProbe
            )
            return
        }
        guard launchProbe.closeAfterReady else {
            return
        }
        DispatchQueue.main.async { [weak self] in
            self?.windows.values.forEach { $0.close() }
            NSApplication.shared.terminate(nil)
        }
    }

    private func beginUse(
        request: LocalMaxxingRuntimeUseRequest,
        activation: LocalMaxxingRuntimeActivation,
        documentURL: URL,
        launchProbe: LocalMaxxingRuntimeLaunchProbe
    ) {
        let documentURL = documentURL.standardizedFileURL
        guard activeUseDocuments[documentURL] == nil else { return }
        activeUseDocuments[documentURL] = activation.artifactSHA256
        useFailureStages[documentURL] = "scenario_execution"
        guard let webView = windows[documentURL]?.window?.contentView as? WKWebView else {
            activeUseDocuments.removeValue(forKey: documentURL)
            recordUseFailure(
                LocalMaxxingRuntimeUseError.webViewMissing,
                request: request,
                documentURL: documentURL,
                closeAfterUse: launchProbe.closeAfterUse
            )
            return
        }
        Task { @MainActor [weak self] in
            guard let self else { return }
            do {
                let fixtureInstaller: (
                    @MainActor (LocalMaxxingRuntimeUseFixturePayload) async throws -> Void
                )?
                let storageSnapshotProvider: (
                    @MainActor () throws -> [String: Any]
                )?
                let initialDataInstaller: (
                    @MainActor ([String: Any]) throws -> Void
                )?
                let recordSnapshotProvider: (@MainActor () throws -> [String: Any])?
                if activation.isStaticRecords {
                    recordSnapshotProvider = { [weak self] in
                        guard let controller = self?.windows[documentURL] else {
                            throw LocalMaxxingRuntimeUseError.webViewMissing
                        }
                        return try controller.readUseRecordSnapshot()
                    }
                } else {
                    recordSnapshotProvider = nil
                }
                let quiescenceWaiter: (
                    @MainActor () async throws -> Void
                )?
                let managedHelperProvider: (
                    @MainActor () -> Bool
                )?
                if activation.isPythonHandler || activation.isStaticRecords {
                    fixtureInstaller = { [weak self] fixture in
                        guard let controller = self?.windows[documentURL] else {
                            throw LocalMaxxingRuntimeUseError.webViewMissing
                        }
                        try await controller.installQualificationFixture(fixture)
                    }
                    storageSnapshotProvider = { [weak self] in
                        guard let controller = self?.windows[documentURL] else {
                            throw LocalMaxxingRuntimeUseError.webViewMissing
                        }
                        return try controller.readUseStorage()
                    }
                    initialDataInstaller = { [weak self] initialData in
                        guard let controller = self?.windows[documentURL] else {
                            throw LocalMaxxingRuntimeUseError.webViewMissing
                        }
                        try controller.installQualificationInitialData(initialData)
                    }
                    quiescenceWaiter = { [weak self] in
                        guard let controller = self?.windows[documentURL] else {
                            throw LocalMaxxingRuntimeUseError.webViewMissing
                        }
                        try await controller.waitForUseQuiescence()
                    }
                    managedHelperProvider = { [weak self] in
                        self?.windows[documentURL]?.hasManagedPythonHelper() == true
                    }
                } else {
                    fixtureInstaller = nil
                    storageSnapshotProvider = nil
                    initialDataInstaller = nil
                    quiescenceWaiter = nil
                    managedHelperProvider = nil
                }
                let evidence = try await LocalMaxxingRuntimeUseExecutor.execute(
                    request: request,
                    activation: activation,
                    documentPath: documentURL.resolvingSymlinksInPath().path,
                    webView: webView,
                    generatedWindowCount: windows.count,
                    runtimeFailure: { [weak self] in
                        self?.useFailureReasons[activation.artifactSHA256]
                    },
                    networkAttemptCount: { [weak self] in
                        self?.windows[documentURL]?.useNetworkViolationCount ?? 0
                    },
                    qualificationFixtureInstaller: fixtureInstaller,
                    runtimeStorageSnapshotProvider: storageSnapshotProvider,
                    runtimeRecordSnapshotProvider: recordSnapshotProvider,
                    qualificationInitialDataInstaller: initialDataInstaller,
                    applicationQuiescenceWaiter: quiescenceWaiter,
                    runtimeManagedHelperProvider: managedHelperProvider,
                    workflowTraceProvider: { [weak self] specs in
                        guard let controller = self?.windows[documentURL] else { throw LocalMaxxingRuntimeUseError.webViewMissing }
                        return try controller.readWorkflowTrace(specs)
                    }
                )
                try LocalMaxxingRuntimeUseExecutor.write(
                    evidence,
                    request: request
                )
            } catch {
                recordUseFailure(
                    error,
                    request: request,
                    documentURL: documentURL,
                    closeAfterUse: false
                )
            }
            activeUseDocuments.removeValue(forKey: documentURL)
            if launchProbe.closeAfterUse {
                windows.values.forEach { $0.close() }
                NSApplication.shared.terminate(nil)
            }
        }
    }

    private func documentDidFail(_ error: Error, documentURL: URL) {
        guard let launchProbe else {
            return
        }
        let selected = documentURL.standardizedFileURL
        if let activationDigest = activeUseDocuments[selected] {
            useFailureReasons[activationDigest] =
                LocalMaxxingRuntimeUseError.networkRequest.rawValue
            return
        }
        if let useRequest = launchProbe.useRequest {
            recordUseFailure(
                error,
                request: useRequest,
                documentURL: selected,
                closeAfterUse: launchProbe.closeAfterUse
            )
            return
        }
        guard launchProbe.requestedProofPath != nil else {
            if launchProbe.closeAfterUse {
                NSApplication.shared.terminate(nil)
            }
            return
        }
        do {
            try launchProbe.recordFailure(error)
        } catch {
            reportProbeError(error)
            return
        }
        guard launchProbe.closeAfterReady || launchProbe.closeAfterUse else {
            return
        }
        DispatchQueue.main.async {
            NSApplication.shared.terminate(nil)
        }
    }

    private func recordUseFailure(
        _ error: Error,
        request: LocalMaxxingRuntimeUseRequest,
        documentURL: URL,
        closeAfterUse: Bool
    ) {
        do {
            _ = try LocalMaxxingRuntimeUseExecutor.writeFailure(
                request: request,
                documentPath: documentURL.resolvingSymlinksInPath().path,
                error: error,
                stage: useFailureStages[documentURL] ?? "document_staging"
            )
        } catch {
            reportProbeError(error)
        }
        guard closeAfterUse else { return }
        DispatchQueue.main.async { [weak self] in
            self?.windows.values.forEach { $0.close() }
            NSApplication.shared.terminate(nil)
        }
    }

    private func reportProbeError(_ error: Error) {
        guard launchProbe?.runsInBackground == true else {
            NSApplication.shared.presentError(error)
            return
        }
        // Proof-write failures must remain failures, not wait for someone to
        // dismiss an invisible alert in a self-closing verification process.
        FileHandle.standardError.write(Data("runtime_launch_probe_failed: \(error.localizedDescription)\n".utf8))
        DispatchQueue.main.async { NSApplication.shared.terminate(nil) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(
        _ sender: NSApplication
    ) -> Bool {
        true
    }

    func applicationWillTerminate(_ notification: Notification) {
        windows.values.forEach { $0.stopPythonSession() }
        for (url, started) in scopedResources where started {
            url.stopAccessingSecurityScopedResource()
        }
        scopedResources.removeAll()
    }

    private func retainSecurityScope(_ url: URL) {
        let selected = url.standardizedFileURL
        guard scopedResources[selected] != true else { return }
        scopedResources[selected] = selected.startAccessingSecurityScopedResource()
    }

    private func configureLaunchProbe(arguments: [String]) -> Bool {
        if launchProbeConfigurationAttempted {
            return launchProbe != nil
                || !LocalMaxxingRuntimeLaunchProbe.hasProbeArguments(arguments)
        }
        launchProbeConfigurationAttempted = true
        do {
            launchProbe = try LocalMaxxingRuntimeLaunchProbe.configured(
                arguments: arguments
            )
            return true
        } catch {
            // A malformed automated probe must fail without an unattended
            // modal alert. The launcher observes the missing proof/exit.
            if LocalMaxxingRuntimeLaunchProbe.hasProbeArguments(arguments) {
                FileHandle.standardError.write(Data("runtime_launch_probe_invalid: \(error.localizedDescription)\n".utf8))
            } else {
                NSApplication.shared.presentError(error)
            }
            return false
        }
    }
}
