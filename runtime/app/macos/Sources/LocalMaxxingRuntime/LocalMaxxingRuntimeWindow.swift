import AppKit
import WebKit

@MainActor
final class LocalMaxxingRuntimeNetworkGuard: NSObject, WKScriptMessageHandler {
    static let handlerName = "localmaxxingNetworkViolation"
    private(set) var violationCount = 0

    func install(on configuration: WKWebViewConfiguration) {
        configuration.userContentController.add(
            self,
            name: Self.handlerName
        )
        configuration.userContentController.addUserScript(
            WKUserScript(
                source: Self.source,
                injectionTime: .atDocumentStart,
                forMainFrameOnly: false,
                in: .page
            )
        )
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) {
        guard message.name == Self.handlerName else { return }
        violationCount += 1
    }

    static let source = #"""
        (() => {
          "use strict";
          const handler = window.webkit && window.webkit.messageHandlers
            && window.webkit.messageHandlers.localmaxxingNetworkViolation;
          const report = () => { try { handler.postMessage("blocked"); } catch (_) {} };
          const allowed = (input) => {
            try {
              const raw = input && typeof input === "object" && "url" in input
                ? input.url : input;
              const url = new URL(String(raw), document.baseURI);
              return ["app-resource:", "data:", "blob:", "about:"].includes(url.protocol);
            } catch (_) { return false; }
          };
          const lock = (owner, name, value) => {
            try {
              Object.defineProperty(owner, name, {
                value, writable: false, configurable: false
              });
            } catch (_) { report(); }
          };
          if (typeof window.fetch === "function") {
            const originalFetch = window.fetch.bind(window);
            lock(window, "fetch", (...args) => {
              if (!allowed(args[0])) {
                report();
                return Promise.reject(new TypeError("Network access is disabled"));
              }
              return originalFetch(...args);
            });
          }
          if (window.XMLHttpRequest && window.XMLHttpRequest.prototype) {
            const originalOpen = window.XMLHttpRequest.prototype.open;
            lock(window.XMLHttpRequest.prototype, "open", function(method, url, ...rest) {
              if (!allowed(url)) {
                report();
                throw new DOMException("Network access is disabled", "SecurityError");
              }
              return originalOpen.call(this, method, url, ...rest);
            });
          }
          for (const name of ["WebSocket", "EventSource", "RTCPeerConnection", "webkitRTCPeerConnection"]) {
            if (typeof window[name] === "function") {
              lock(window, name, function() {
                report();
                throw new DOMException("Network access is disabled", "SecurityError");
              });
            }
          }
          if (navigator && typeof navigator.sendBeacon === "function") {
            lock(navigator, "sendBeacon", (url) => {
              if (!allowed(url)) report();
              return false;
            });
          }
          if (typeof window.open === "function") {
            lock(window, "open", (url) => {
              if (!allowed(url)) report();
              return null;
            });
          }
          const originalSetAttribute = Element.prototype.setAttribute;
          lock(Element.prototype, "setAttribute", function(name, value) {
            const field = String(name).toLowerCase();
            if (["src", "href", "action", "formaction", "poster"].includes(field)
                && !allowed(value)) {
              report();
              throw new DOMException("Network access is disabled", "SecurityError");
            }
            return originalSetAttribute.call(this, name, value);
          });
          const observer = new MutationObserver((records) => {
            for (const record of records) {
              if (record.type !== "attributes") continue;
              const value = record.target.getAttribute(record.attributeName);
              if (value && !allowed(value)) report();
            }
          });
          observer.observe(document, {
            subtree: true,
            attributes: true,
            attributeFilter: ["src", "href", "action", "formaction", "poster"]
          });
        })();
        """#
}

@MainActor
final class LocalMaxxingRuntimeWindowController: NSWindowController {
    let request: LocalMaxxingRuntimeDocumentRequest
    private let status = NSTextField(wrappingLabelWithString: "Preparing…")
    private let onReady: (LocalMaxxingRuntimeActivation) -> Void
    private let onFailure: (Error) -> Void
    private var schemeHandler: LocalMaxxingRuntimeSchemeHandler?
    private var navigationPolicy: LocalMaxxingRuntimeNavigationPolicy?
    private var viewerShell: LocalMaxxingRuntimeViewerShellViewController?
    private var viewerToolbarController: LocalMaxxingRuntimeViewerToolbarController?
    private var networkGuard: LocalMaxxingRuntimeNetworkGuard?
    private var pythonSession: LocalMaxxingRuntimePythonSession?
    private var runtimeBridge: LocalMaxxingRuntimeBridge?
    private var recordsBridge: LocalMaxxingRuntimeRecordsBridge?
    private var clipboardBridge: LocalMaxxingRuntimeClipboard?
    private var exportBridge: LocalMaxxingRuntimeExport?
    private var nativeKeyMonitor: Any?
    private var observedArtifactSHA256 = ""
    var loadedArtifactSHA256: String { observedArtifactSHA256 }
    private var observedHandlerOutcomeGeneration = 0
    private weak var installedWebView: WKWebView?

    var useNetworkViolationCount: Int {
        networkGuard?.violationCount ?? 0
    }

    static func usesPersistentDataStore(
        for usePlan: LocalMaxxingRuntimeUsePlan?
    ) -> Bool {
        usePlan == nil || usePlan?.persistenceExpectation == "preserve"
    }

    init(
        request: LocalMaxxingRuntimeDocumentRequest,
        onReady: @escaping (LocalMaxxingRuntimeActivation) -> Void = { _ in },
        onFailure: @escaping (Error) -> Void = { _ in }
    ) {
        self.request = request
        self.onReady = onReady
        self.onFailure = onFailure
        let frame = NSRect(x: 0, y: 0, width: 900, height: 640)
        let window = NSWindow(
            contentRect: frame,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = request.url.deletingPathExtension().lastPathComponent
        window.representedURL = request.url
        window.tabbingMode = .disallowed
        window.isRestorable = false
        status.alignment = .center
        status.frame = NSRect(x: 40, y: 280, width: 820, height: 80)
        window.contentView = NSView(frame: frame)
        window.contentView?.addSubview(status)
        window.center()
        super.init(window: window)
        window.delegate = self
    }

    required init?(coder: NSCoder) {
        nil
    }

    func showPreparing(background: Bool = false) {
        if background {
            // Keep a real sized NSWindow and WKWebView for native checks,
            // without ordering a test document onto the user's desktop.
            window?.orderOut(nil)
            return
        }
        showWindow(nil)
        window?.makeKeyAndOrderFront(nil)
    }

    func install(
        _ activation: LocalMaxxingRuntimeActivation,
        stagedArtifactURL: URL? = nil,
        usePlan: LocalMaxxingRuntimeUsePlan? = nil,
        usePhase: LocalMaxxingRuntimeUsePhase? = nil,
        noninteractive: Bool = false,
        pythonQualificationMode: Bool = false
    ) throws {
        try activation.validate(
            for: request,
            stagedArtifactURL: stagedArtifactURL
        )
        // The document can remain usable while Studio publishes a successor.
        // Bind the visible version to loaded bytes, never the mutable filename.
        window?.title = "\(activation.name) · \(activation.artifactSHA256.prefix(8))"
        window?.minSize = NSSize(
            width: activation.window.minimumWidth,
            height: activation.window.minimumHeight
        )
        window?.setContentSize(NSSize(
            width: activation.window.width,
            height: activation.window.height
        ))
        window?.center()
        if activation.isPortableOutcome {
            let session = try LocalMaxxingRuntimeRendererRegistry.makeSession(
                activation: activation
            )
            let shell = LocalMaxxingRuntimeViewerShellViewController(
                activation: activation,
                session: session
            )
            window?.contentViewController = shell
            if let window {
                viewerToolbarController = LocalMaxxingRuntimeViewerToolbarController(
                    shell: shell,
                    window: window
                )
            }
            viewerShell = shell
            window?.makeFirstResponder(shell.view)
            onReady(activation)
            return
        }
        window?.toolbar = nil
        let index = try LocalMaxxingRuntimeResourceIndex(activation: activation)
        let clipboardURL = activation.entryResourceURL.deletingLastPathComponent()
            .appendingPathComponent(LocalMaxxingRuntimeClipboard.filename)
        let hasClipboard = try index.contains(clipboardURL)
        if hasClipboard {
            let contract = try index.load(clipboardURL)
            guard Bundle.main.object(forInfoDictionaryKey: "LMXClipboardWriteVersion") as? Int == 1,
                  LocalMaxxingRuntimeClipboard.contractSupported(contract.data) else {
                throw LocalMaxxingRuntimeResourceError.unavailable
            }
        }
        let exportURL = activation.entryResourceURL.deletingLastPathComponent().appendingPathComponent(LocalMaxxingRuntimeExport.filename)
        let hasExport = try index.contains(exportURL)
        if hasExport {
            let contract = try index.load(exportURL)
            guard Bundle.main.object(forInfoDictionaryKey: "LMXCSVExportVersion") as? Int == 1,
                  LocalMaxxingRuntimeExport.contractSupported(contract.data) else { throw LocalMaxxingRuntimeResourceError.unavailable }
        }
        let handler = LocalMaxxingRuntimeSchemeHandler(index: index, consumerPlan: usePlan)
        let policy = LocalMaxxingRuntimeNavigationPolicy(
            namespace: activation.resourceNamespace
        )
        policy.onReady = { [weak self] in
            self?.onReady(activation)
        }
        policy.onFailure = { [weak self] error in
            self?.onFailure(error)
        }
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = Self.usesPersistentDataStore(for: usePlan)
            ? .default() : .nonPersistent()
        configuration.preferences.javaScriptCanOpenWindowsAutomatically = false
        configuration.setURLSchemeHandler(handler, forURLScheme: "app-resource")
        let guardrail = LocalMaxxingRuntimeNetworkGuard()
        guardrail.install(on: configuration)
        var admittedSession: LocalMaxxingRuntimePythonSession?
        var admittedBridge: LocalMaxxingRuntimeBridge?
        if activation.isStaticRecords {
            let session = try LocalMaxxingRuntimeRecordsSession(activation: activation, usePlanSHA256: usePlan?.planSHA256, noninteractive: noninteractive)
            do {
                if let usePlan, let usePhase, let phase = usePlan.phases[usePhase],
                   !usePlan.continuesRecords,
                   usePhase == .first || phase.persistenceExpected == "not_applicable" {
                    try session.installUseInitialData(phase.initialData)
                }
            } catch {
                session.close()
                throw error
            }
            let bridge = LocalMaxxingRuntimeRecordsBridge(namespace: activation.resourceNamespace, session: session,
                                                         artifactSHA256: activation.artifactSHA256)
            bridge.install(on: configuration)
            recordsBridge = bridge
        }
        if activation.isPythonHandler {
            let admission = try LocalMaxxingRuntimePythonAdmissionVerifier.verify(
                activation: activation,
                qualificationMode: pythonQualificationMode,
                allowAdoptionPrompt: !noninteractive
            )
            let session = try LocalMaxxingRuntimePythonSession(
                activation: activation,
                admission: admission,
                usePlanSHA256: usePlan?.planSHA256
            )
            if let usePlan, let usePhase,
               let phasePlan = usePlan.phases[usePhase],
               !usePlan.continuesRecords,
               usePhase == .first
                    || phasePlan.persistenceExpected == "not_applicable" {
                try session.installUseInitialData(phasePlan.initialData)
            }
            guard let candidate = activation.pythonHandler else {
                session.close()
                throw LocalMaxxingRuntimePythonError.activationMissing
            }
            let bridge = LocalMaxxingRuntimeBridge(
                namespace: activation.resourceNamespace,
                admittedMethods: candidate.handlerMethods,
                fileGrants: candidate.fileGrants,
                session: session
            )
            bridge.install(on: configuration)
            admittedSession = session
            admittedBridge = bridge
        }
        if hasClipboard {
            let clipboard = noninteractive && usePlan != nil && usePhase != nil
                ? LocalMaxxingRuntimeClipboard.qualification(namespace: activation.resourceNamespace, appName: activation.name,
                    artifactSHA256: activation.artifactSHA256)
                : noninteractive ? LocalMaxxingRuntimeClipboard(namespace: activation.resourceNamespace, appName: activation.name,
                    artifactSHA256: activation.artifactSHA256, confirm: { _, _ in false })
                : LocalMaxxingRuntimeClipboard(namespace: activation.resourceNamespace, appName: activation.name,
                    artifactSHA256: activation.artifactSHA256, reader: { NSPasteboard.general.string(forType: .string) })
            clipboard.install(on: configuration)
            clipboardBridge = clipboard
        }
        if hasExport {
            let fixture: URL?
            if noninteractive, let usePlan, usePhase != nil {
                fixture = try LocalMaxxingRuntimeNativeObservations.exportFixtureDirectory(
                    artifactSHA256: activation.artifactSHA256, planSHA256: usePlan.planSHA256)
            } else { fixture = nil }
            let exporter = LocalMaxxingRuntimeExport(namespace: activation.resourceNamespace, appName: activation.name,
                artifactSHA256: activation.artifactSHA256, fixtureDirectory: fixture,
                selectDestination: noninteractive ? { _, _ in nil } : { app, filename in
                    let panel = NSSavePanel(); panel.title = "Export CSV from \(app)"
                    panel.nameFieldStringValue = filename; panel.allowedContentTypes = [.commaSeparatedText]
                    panel.allowsOtherFileTypes = false; panel.isExtensionHidden = false
                    return panel.runModal() == .OK ? panel.url : nil
                })
            exporter.install(on: configuration)
            exportBridge = exporter
        }
        if let usePlan {
            try LocalMaxxingRuntimeConsumerTrace.install(usePlan, on: configuration)
        }
        let webView = WKWebView(frame: .zero, configuration: configuration)
        exportBridge?.bind(to: webView)
        clipboardBridge?.bind(to: webView)
        webView.navigationDelegate = policy
        webView.uiDelegate = policy
        webView.allowsBackForwardNavigationGestures = false
        window?.contentView = webView
        schemeHandler = handler
        navigationPolicy = policy
        networkGuard = guardrail
        pythonSession = admittedSession
        runtimeBridge = admittedBridge
        installedWebView = webView
        observedArtifactSHA256 = activation.artifactSHA256
        LocalMaxxingRuntimeNativeObservations.record("open", artifactSHA256: observedArtifactSHA256)
        if nativeKeyMonitor == nil {
            nativeKeyMonitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                if event.window === self?.window {
                    LocalMaxxingRuntimeNativeObservations.record("keyboard", artifactSHA256: self?.observedArtifactSHA256 ?? "",
                                                                 value: event.charactersIgnoringModifiers ?? "")
                }
                return event
            }
        }
        webView.load(URLRequest(url: activation.entryResourceURL))
    }

    func stopPythonSession() {
        clipboardBridge?.close(configuration: installedWebView?.configuration)
        clipboardBridge = nil
        exportBridge?.close(configuration: installedWebView?.configuration)
        exportBridge = nil
        runtimeBridge?.close(configuration: installedWebView?.configuration)
        recordsBridge?.close(configuration: installedWebView?.configuration)
        recordsBridge = nil
        runtimeBridge = nil
        pythonSession?.close()
        pythonSession = nil
    }

    func installQualificationFixture(
        _ fixture: LocalMaxxingRuntimeUseFixturePayload
    ) async throws {
        guard let runtimeBridge else {
            throw LocalMaxxingRuntimeUseError.fixtureInvalid
        }
        try await runtimeBridge.installQualificationFixture(fixture)
    }

    func readWorkflowTrace(_ specs: [[String: String]]) throws -> String {
        guard let pythonSession else { throw LocalMaxxingRuntimeUseError.webViewMissing }
        return try pythonSession.readWorkflowTrace(specs)
    }

    func readUseStorage() throws -> [String: Any] {
        if let recordsBridge { return try recordsBridge.session.readUseStorage() }
        guard let pythonSession else {
            throw LocalMaxxingRuntimeUseError.observationUnsupported
        }
        return try pythonSession.readUseStorage()
    }

    func readUseRecordSnapshot() throws -> [String: Any] {
        guard let recordsBridge else { throw LocalMaxxingRuntimeRecordsError.invalid }
        return try recordsBridge.session.readUseRecordSnapshot()
    }

    func installQualificationInitialData(_ initialData: [String: Any]) throws {
        if let recordsBridge { return try recordsBridge.session.installUseInitialData(initialData) }
        guard let pythonSession else {
            throw LocalMaxxingRuntimeUseError.observationUnsupported
        }
        try pythonSession.installUseInitialData(initialData)
    }

    func hasManagedPythonHelper() -> Bool {
        pythonSession?.isManagedHelperRunning == true
    }

    func waitForUseQuiescence() async throws {
        if recordsBridge != nil {
            try await LocalMaxxingRuntimeUseExecutor.waitForApplicationQuiescence(hasActiveRequests: { [weak self] in
                (self?.recordsBridge?.activeRequestCount ?? 0) > 0
            })
            return
        }
        guard let runtimeBridge else { return }
        try await LocalMaxxingRuntimeUseExecutor.waitForApplicationQuiescence(
            hasActiveRequests: { [weak self] in
                self?.runtimeBridge?.hasActiveRequests == true
            }
        )
        let generation = runtimeBridge.handlerOutcomeGeneration
        guard generation > observedHandlerOutcomeGeneration else { return }
        observedHandlerOutcomeGeneration = generation
        guard let code = runtimeBridge.lastHandlerFailureCode else { return }
        guard let failure = LocalMaxxingRuntimePythonHelperFailure(code) else {
            throw LocalMaxxingRuntimeUseError.actionFailed
        }
        throw failure
    }

    func showFailure(_ error: Error) {
        viewerShell = nil
        viewerToolbarController = nil
        window?.toolbar = nil
        let root = NSView(frame: window?.contentView?.bounds ?? .zero)
        let heading = NSTextField(labelWithString: "This result could not be opened")
        heading.font = .systemFont(ofSize: 22, weight: .semibold)
        heading.alignment = .center
        heading.translatesAutoresizingMaskIntoConstraints = false
        status.stringValue = error.localizedDescription
        status.alignment = .center
        status.textColor = .secondaryLabelColor
        status.maximumNumberOfLines = 3
        status.translatesAutoresizingMaskIntoConstraints = false
        let details = NSButton(
            title: "Show Technical Details",
            target: self,
            action: #selector(showFailureDetails)
        )
        details.bezelStyle = .inline
        details.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(heading)
        root.addSubview(status)
        root.addSubview(details)
        NSLayoutConstraint.activate([
            heading.centerXAnchor.constraint(equalTo: root.centerXAnchor),
            heading.centerYAnchor.constraint(equalTo: root.centerYAnchor, constant: -36),
            heading.leadingAnchor.constraint(greaterThanOrEqualTo: root.leadingAnchor, constant: 40),
            heading.trailingAnchor.constraint(lessThanOrEqualTo: root.trailingAnchor, constant: -40),
            status.topAnchor.constraint(equalTo: heading.bottomAnchor, constant: 12),
            status.leadingAnchor.constraint(equalTo: root.leadingAnchor, constant: 60),
            status.trailingAnchor.constraint(equalTo: root.trailingAnchor, constant: -60),
            details.topAnchor.constraint(equalTo: status.bottomAnchor, constant: 14),
            details.centerXAnchor.constraint(equalTo: root.centerXAnchor),
        ])
        window?.contentViewController = nil
        window?.contentView = root
        failureTechnicalDetail = Self.sanitizedTechnicalDetail(error)
    }

    private var failureTechnicalDetail = ""

    @objc private func showFailureDetails() {
        let alert = NSAlert()
        alert.messageText = "Technical Details"
        alert.informativeText = failureTechnicalDetail
        alert.alertStyle = .informational
        alert.addButton(withTitle: "Done")
        if let window {
            alert.beginSheetModal(for: window)
        } else {
            alert.runModal()
        }
    }

    private static func sanitizedTechnicalDetail(_ error: Error) -> String {
        let type = String(reflecting: Swift.type(of: error))
            .split(separator: ".")
            .last
            .map(String.init) ?? "RuntimeError"
        let message = error.localizedDescription
            .replacingOccurrences(of: "\n", with: " ")
            .prefix(600)
        let cocoa = error as NSError
        let underlying = cocoa.userInfo[NSUnderlyingErrorKey] as? NSError
        let cause = underlying.map { " Underlying: \($0.domain) code=\($0.code)." } ?? ""
        return "\(type): \(message) [\(cocoa.domain) code=\(cocoa.code)].\(cause)"
    }

    func viewerSupports(_ capability: LocalMaxxingRuntimeViewerCapability) -> Bool {
        viewerShell?.supports(capability) == true
    }

    func performViewerCommand(_ command: LocalMaxxingRuntimeViewerCommand) {
        viewerShell?.perform(command)
    }

    func toggleViewerSidebar() { viewerShell?.toggleSidebar() }
    func toggleViewerInspector() { viewerShell?.toggleInspector() }
    func focusViewerSearch() { viewerToolbarController?.focusSearch() }
}

extension LocalMaxxingRuntimeWindowController: NSWindowDelegate {
    func windowWillClose(_ notification: Notification) {
        LocalMaxxingRuntimeNativeObservations.record("close", artifactSHA256: observedArtifactSHA256)
        if let nativeKeyMonitor { NSEvent.removeMonitor(nativeKeyMonitor) }
        nativeKeyMonitor = nil
        stopPythonSession()
    }
}
