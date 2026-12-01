import AppKit
import Foundation

struct LocalMaxxingRuntimeWorkflowInput: Decodable, Equatable, Sendable {
    let id: String
    let type: String
    let required: Bool
    let description: String
    let options: [String]
}

struct LocalMaxxingRuntimeWorkflowOutput: Decodable, Equatable, Sendable {
    let id: String
    let type: String
    let description: String
    let path: String?
}

struct LocalMaxxingRuntimeWorkflowFileLimits: Decodable, Equatable, Sendable {
    let maxOperations: Int
    let maxFilesPerList: Int
    let maxFileReadBytes: Int
    let maxTotalReadBytes: Int
    let maxFileWriteBytes: Int
    let maxTotalWriteBytes: Int

    enum CodingKeys: String, CodingKey {
        case maxOperations = "max_operations"
        case maxFilesPerList = "max_files_per_list"
        case maxFileReadBytes = "max_file_read_bytes"
        case maxTotalReadBytes = "max_total_read_bytes"
        case maxFileWriteBytes = "max_file_write_bytes"
        case maxTotalWriteBytes = "max_total_write_bytes"
    }
}

struct LocalMaxxingRuntimeWorkflowModelBudget: Decodable, Equatable, Sendable {
    let maxModelCalls: Int
    let maxFrontierCalls: Int
    let maxFrontierTokens: Int

    enum CodingKeys: String, CodingKey {
        case maxModelCalls = "max_model_calls"
        case maxFrontierCalls = "max_frontier_calls"
        case maxFrontierTokens = "max_frontier_tokens"
    }
}

struct LocalMaxxingRuntimeWorkflowGrantRequest: Decodable, Equatable, Sendable {
    let readPatterns: [String]
    let writePatterns: [String]
    let modelRoutes: [String]
    let contentSharing: String
    let fileLimits: LocalMaxxingRuntimeWorkflowFileLimits
    let modelBudget: LocalMaxxingRuntimeWorkflowModelBudget
    let lifetimeMS: Int

    enum CodingKeys: String, CodingKey {
        case readPatterns = "read_patterns"
        case writePatterns = "write_patterns"
        case modelRoutes = "model_routes"
        case contentSharing = "content_sharing"
        case fileLimits = "file_limits"
        case modelBudget = "model_budget"
        case lifetimeMS = "lifetime_ms"
    }
}

struct LocalMaxxingRuntimeWorkflowGrant: Decodable, Equatable, Sendable {
    let grantID: String
    let workflowSHA256: String
    let rootPath: String
    let readPatterns: [String]
    let writePatterns: [String]
    let providers: [String]
    let contentSharing: String
    let expiresAtMS: Int
    let revoked: Bool
    let fileLimits: LocalMaxxingRuntimeWorkflowFileLimits
    let modelBudget: LocalMaxxingRuntimeWorkflowModelBudget

    enum CodingKeys: String, CodingKey {
        case grantID = "grant_id"
        case workflowSHA256 = "workflow_sha256"
        case rootPath = "root_path"
        case readPatterns = "read_patterns"
        case writePatterns = "write_patterns"
        case providers
        case contentSharing = "content_sharing"
        case expiresAtMS = "expires_at_ms"
        case revoked
        case fileLimits = "file_limits"
        case modelBudget = "model_budget"
    }
}

struct LocalMaxxingRuntimeWorkflowActivation: Decodable, Equatable, Sendable {
    let schemaVersion: Int
    let documentKind: String
    let canonicalDocumentPath: String
    let workflowSHA256: String
    let workflowID: String
    let version: String
    let name: String
    let description: String
    let outcome: String
    let inputs: [LocalMaxxingRuntimeWorkflowInput]
    let outputs: [LocalMaxxingRuntimeWorkflowOutput]
    let grantRequest: LocalMaxxingRuntimeWorkflowGrantRequest
    let stateDirectory: String
    let grantStatus: String
    let grant: LocalMaxxingRuntimeWorkflowGrant?
    let run: LocalMaxxingRuntimeWorkflowRuntimeState?
    let documentSizeBytes: Int
    let sealedDocumentImmutable: Bool

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case documentKind = "document_kind"
        case canonicalDocumentPath = "canonical_document_path"
        case workflowSHA256 = "workflow_sha256"
        case workflowID = "workflow_id"
        case version
        case name
        case description
        case outcome
        case inputs
        case outputs
        case grantRequest = "grant_request"
        case stateDirectory = "state_directory"
        case grantStatus = "grant_status"
        case grant
        case run
        case documentSizeBytes = "document_size_bytes"
        case sealedDocumentImmutable = "sealed_document_immutable"
    }

    func validate(for request: LocalMaxxingRuntimeDocumentRequest) throws {
        let canonical = URL(fileURLWithPath: canonicalDocumentPath).standardizedFileURL
        let state = URL(fileURLWithPath: stateDirectory).standardizedFileURL
        let valid = schemaVersion == 1
            && documentKind == "workflow"
            && request.kind == .workflow
            && canonical == request.url
            && LocalMaxxingRuntimeActivation.isSHA256(workflowSHA256)
            && state.lastPathComponent == workflowSHA256
            && !workflowID.isEmpty && !name.isEmpty && !version.isEmpty
            && !outcome.isEmpty && !outputs.isEmpty
            && documentSizeBytes > 0 && documentSizeBytes <= 1_048_576
            && sealedDocumentImmutable
            && ["required", "active", "expired", "revoked"].contains(grantStatus)
            && (grant?.workflowSHA256 == workflowSHA256 || grant == nil)
        guard valid else {
            throw LocalMaxxingRuntimeActivationError.policyMismatch(
                "workflow_activation"
            )
        }
    }
}

struct LocalMaxxingRuntimeWorkflowRuntimeState: Decodable, Equatable, Sendable {
    let runID: String
    let status: String
    let processActive: Bool?

    enum CodingKeys: String, CodingKey {
        case runID = "run_id"
        case status
        case processActive = "process_active"
    }
}

struct LocalMaxxingRuntimeWorkflowNodeState: Decodable, Equatable, Sendable {
    let nodeID: String
    let status: String
    let leaseEpoch: Int
    let lastIncident: String

    enum CodingKeys: String, CodingKey {
        case nodeID = "node_id"
        case status
        case leaseEpoch = "lease_epoch"
        case lastIncident = "last_incident"
    }
}

struct LocalMaxxingRuntimeWorkflowEngineState: Decodable, Equatable, Sendable {
    let runID: String
    let action: String
    let workflowState: String
    let lastSequence: Int
    let waitReason: String
    let wakeAtMS: Int?
    let nodes: [LocalMaxxingRuntimeWorkflowNodeState]

    enum CodingKeys: String, CodingKey {
        case runID = "run_id"
        case action
        case workflowState = "workflow_state"
        case lastSequence = "last_sequence"
        case waitReason = "wait_reason"
        case wakeAtMS = "wake_at_ms"
        case nodes
    }
}

struct LocalMaxxingRuntimeWorkflowResolvedOutput: Decodable, Equatable, Sendable {
    let id: String
    let type: String
    let description: String
    let path: String
    let available: Bool
    let valueSHA256: String
    let revealPath: String?

    enum CodingKeys: String, CodingKey {
        case id
        case type
        case description
        case path
        case available
        case valueSHA256 = "value_sha256"
        case revealPath = "reveal_path"
    }
}

struct LocalMaxxingRuntimeWorkflowSnapshot: Decodable, Equatable, Sendable {
    let schemaVersion: Int
    let runtime: String
    let ok: Bool
    let activation: LocalMaxxingRuntimeWorkflowActivation
    let runtimeState: LocalMaxxingRuntimeWorkflowRuntimeState?
    let engineState: LocalMaxxingRuntimeWorkflowEngineState?
    let outputs: [LocalMaxxingRuntimeWorkflowResolvedOutput]?

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case runtime
        case ok
        case activation
        case runtimeState = "runtime_state"
        case engineState = "engine_state"
        case outputs
    }
}

private struct LocalMaxxingRuntimeWorkflowFailureEnvelope: Decodable {
    let error: Failure?
    struct Failure: Decodable { let reason: String? }
}

@MainActor
final class LocalMaxxingRuntimeWorkflowClient {
    private let environment: [String: String]
    private let stateRootURL: URL
    private let runtimeExecutableURL: URL?
    private let engineExecutableURL: URL?

    init(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        stateRootURL: URL? = nil,
        runtimeExecutableURL: URL? =
            LocalMaxxingRuntimeActivationClient.bundledRuntimeExecutableURL(),
        engineExecutableURL: URL? =
            LocalMaxxingRuntimeWorkflowClient.bundledEngineExecutableURL()
    ) {
        self.environment = LocalMaxxingRuntimeActivationClient.safeEnvironment(
            environment
        )
        self.stateRootURL = stateRootURL ?? Self.defaultStateRootURL()
        self.runtimeExecutableURL = runtimeExecutableURL
        self.engineExecutableURL = engineExecutableURL
    }

    func commandPlan(
        _ command: String,
        request: LocalMaxxingRuntimeDocumentRequest,
        extraArguments: [String] = []
    ) -> LocalMaxxingRuntimeCommandPlan {
        var arguments = [
            command,
            request.url.path,
            "--state-root",
            stateRootURL.path,
        ]
        if [
            "workflow-run", "workflow-pause", "workflow-resume",
            "workflow-stop",
        ].contains(command), let engineExecutableURL {
            arguments += ["--engine-executable", engineExecutableURL.path]
        }
        arguments += extraArguments
        arguments.append("--json")
        if let runtimeExecutableURL {
            return LocalMaxxingRuntimeCommandPlan(
                executableURL: runtimeExecutableURL,
                arguments: arguments,
                environment: environment
            )
        }
        return LocalMaxxingRuntimeCommandPlan(
            executableURL: URL(fileURLWithPath: "/usr/bin/env"),
            arguments: ["localmaxxing-runtime"] + arguments,
            environment: environment
        )
    }

    func prepare(
        _ request: LocalMaxxingRuntimeDocumentRequest
    ) async throws -> LocalMaxxingRuntimeWorkflowActivation {
        let snapshot = try await execute(
            commandPlan("workflow-prepare-open", request: request),
            request: request
        )
        return snapshot.activation
    }

    func grant(
        _ request: LocalMaxxingRuntimeDocumentRequest,
        folder: URL
    ) async throws -> LocalMaxxingRuntimeWorkflowSnapshot {
        try await execute(
            commandPlan(
                "workflow-grant",
                request: request,
                extraArguments: ["--workspace-root", folder.path]
            ),
            request: request
        )
    }

    func run(
        _ request: LocalMaxxingRuntimeDocumentRequest,
        inputs: [String: Any]
    ) async throws -> LocalMaxxingRuntimeWorkflowSnapshot {
        let data = try JSONSerialization.data(withJSONObject: inputs)
        guard data.count <= 1_048_576,
              let encoded = String(data: data, encoding: .utf8) else {
            throw LocalMaxxingRuntimeActivationError.responseTooLarge
        }
        return try await execute(
            commandPlan(
                "workflow-run",
                request: request,
                extraArguments: [
                    "--inputs-json", encoded,
                    "--request-id", UUID().uuidString,
                ]
            ),
            request: request
        )
    }

    func status(
        _ request: LocalMaxxingRuntimeDocumentRequest
    ) async throws -> LocalMaxxingRuntimeWorkflowSnapshot {
        try await execute(
            commandPlan("workflow-status", request: request),
            request: request
        )
    }

    func control(
        _ action: String,
        request: LocalMaxxingRuntimeDocumentRequest
    ) async throws -> LocalMaxxingRuntimeWorkflowSnapshot {
        try await execute(
            commandPlan(
                "workflow-\(action)",
                request: request,
                extraArguments: ["--request-id", UUID().uuidString]
            ),
            request: request
        )
    }

    private func execute(
        _ plan: LocalMaxxingRuntimeCommandPlan,
        request: LocalMaxxingRuntimeDocumentRequest
    ) async throws -> LocalMaxxingRuntimeWorkflowSnapshot {
        let result = try await LocalMaxxingRuntimeActivationClient.run(plan)
        guard result.output.count <= LocalMaxxingRuntimeActivationClient.maximumResponseBytes else {
            throw LocalMaxxingRuntimeActivationError.responseTooLarge
        }
        guard result.exitCode == 0 else {
            let failure = try? JSONDecoder().decode(
                LocalMaxxingRuntimeWorkflowFailureEnvelope.self,
                from: result.output
            )
            throw LocalMaxxingRuntimeActivationError.rejected(
                failure?.error?.reason ?? "workflow_request_failed"
            )
        }
        let snapshot: LocalMaxxingRuntimeWorkflowSnapshot
        do {
            snapshot = try JSONDecoder().decode(
                LocalMaxxingRuntimeWorkflowSnapshot.self,
                from: result.output
            )
        } catch {
            throw LocalMaxxingRuntimeActivationError.invalidResponse
        }
        guard snapshot.schemaVersion == 1,
              snapshot.runtime == "LocalMaxxing Runtime", snapshot.ok else {
            throw LocalMaxxingRuntimeActivationError.invalidResponse
        }
        try snapshot.activation.validate(for: request)
        return snapshot
    }

    static func defaultStateRootURL() -> URL {
        let root = FileManager.default.urls(
            for: .applicationSupportDirectory,
            in: .userDomainMask
        ).first ?? URL(fileURLWithPath: NSTemporaryDirectory())
        return root
            .appendingPathComponent("LocalMaxxing Runtime", isDirectory: true)
            .appendingPathComponent("Workflows", isDirectory: true)
    }

    static func bundledEngineExecutableURL() -> URL? {
        let candidate = Bundle.main.resourceURL?
            .appendingPathComponent(
                "localmaxxing-workflow-engine",
                isDirectory: true
            )
            .appendingPathComponent("localmaxxing-workflow-engine")
        guard let candidate,
              FileManager.default.isExecutableFile(atPath: candidate.path) else {
            return nil
        }
        return candidate
    }
}

@MainActor
final class LocalMaxxingRuntimeFlowViewController: NSViewController {
    private let request: LocalMaxxingRuntimeDocumentRequest
    private var activation: LocalMaxxingRuntimeWorkflowActivation
    private let client: LocalMaxxingRuntimeWorkflowClient
    private let grantLabel = NSTextField(wrappingLabelWithString: "")
    private let statusLabel = NSTextField(wrappingLabelWithString: "Not started")
    private let progressLabel = NSTextField(labelWithString: "")
    private let controlBoundaryLabel = NSTextField(
        wrappingLabelWithString: "Pause and Stop target only the current exact run. Both cancel the active engine process immediately. Pause preserves recorded progress; Stop records Stopped. Neither action claims completion."
    )
    private let outputStack = NSStackView()
    private var inputControls: [String: NSControl] = [:]
    private var pollTimer: Timer?
    private lazy var runButton = button("Run", #selector(runWorkflow))
    private lazy var pauseButton = button("Pause", #selector(pauseWorkflow))
    private lazy var resumeButton = button("Resume", #selector(resumeWorkflow))
    private lazy var stopButton = button("Stop", #selector(stopWorkflow))
    private lazy var grantButton = button("Choose Folder & Grant Access…", #selector(chooseFolder))
    private lazy var revokeButton = button("Revoke Folder Grant", #selector(revokeGrant))

    init(
        request: LocalMaxxingRuntimeDocumentRequest,
        activation: LocalMaxxingRuntimeWorkflowActivation,
        client: LocalMaxxingRuntimeWorkflowClient
    ) {
        self.request = request
        self.activation = activation
        self.client = client
        super.init(nibName: nil, bundle: nil)
    }

    required init?(coder: NSCoder) { nil }

    override func loadView() {
        let root = NSView()
        let content = NSStackView()
        content.orientation = .vertical
        content.alignment = .leading
        content.spacing = 14
        content.edgeInsets = NSEdgeInsets(top: 28, left: 32, bottom: 28, right: 32)
        content.translatesAutoresizingMaskIntoConstraints = false

        let title = NSTextField(labelWithString: activation.name)
        title.font = .systemFont(ofSize: 26, weight: .semibold)
        content.addArrangedSubview(title)
        let outcome = NSTextField(wrappingLabelWithString: activation.outcome)
        outcome.font = .systemFont(ofSize: 15)
        outcome.textColor = .secondaryLabelColor
        content.addArrangedSubview(outcome)

        let grantHeading = NSTextField(labelWithString: "Folder and model grant")
        grantHeading.font = .systemFont(ofSize: 16, weight: .semibold)
        content.addArrangedSubview(grantHeading)
        grantLabel.maximumNumberOfLines = 7
        content.addArrangedSubview(grantLabel)
        let grantControls = NSStackView(views: [grantButton, revokeButton])
        grantControls.spacing = 10
        content.addArrangedSubview(grantControls)

        if !activation.inputs.isEmpty {
            let inputHeading = NSTextField(labelWithString: "Run inputs")
            inputHeading.font = .systemFont(ofSize: 16, weight: .semibold)
            content.addArrangedSubview(inputHeading)
            for input in activation.inputs {
                content.addArrangedSubview(makeInputRow(input))
            }
        }

        let controls = NSStackView(
            views: [runButton, pauseButton, resumeButton, stopButton]
        )
        controls.spacing = 10
        content.addArrangedSubview(controls)
        controlBoundaryLabel.textColor = .secondaryLabelColor
        content.addArrangedSubview(controlBoundaryLabel)
        statusLabel.maximumNumberOfLines = 3
        content.addArrangedSubview(statusLabel)
        progressLabel.textColor = .secondaryLabelColor
        content.addArrangedSubview(progressLabel)

        let outputHeading = NSTextField(labelWithString: "Outputs")
        outputHeading.font = .systemFont(ofSize: 16, weight: .semibold)
        content.addArrangedSubview(outputHeading)
        outputStack.orientation = .vertical
        outputStack.alignment = .leading
        outputStack.spacing = 8
        content.addArrangedSubview(outputStack)

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.drawsBackground = false
        scroll.documentView = content
        scroll.translatesAutoresizingMaskIntoConstraints = false
        root.addSubview(scroll)
        NSLayoutConstraint.activate([
            scroll.leadingAnchor.constraint(equalTo: root.leadingAnchor),
            scroll.trailingAnchor.constraint(equalTo: root.trailingAnchor),
            scroll.topAnchor.constraint(equalTo: root.topAnchor),
            scroll.bottomAnchor.constraint(equalTo: root.bottomAnchor),
            content.widthAnchor.constraint(equalTo: scroll.contentView.widthAnchor),
        ])
        view = root
        renderGrant()
        renderControls(state: nil)
        pollTimer = Timer.scheduledTimer(
            timeInterval: 1,
            target: self,
            selector: #selector(refreshStatus),
            userInfo: nil,
            repeats: true
        )
        refreshStatus()
    }

    override func viewWillDisappear() {
        pollTimer?.invalidate()
        pollTimer = nil
        super.viewWillDisappear()
    }

    private func makeInputRow(
        _ input: LocalMaxxingRuntimeWorkflowInput
    ) -> NSView {
        let label = NSTextField(
            labelWithString: input.description.isEmpty ? input.id : input.description
        )
        label.frame.size.width = 280
        let control: NSControl
        switch input.type {
        case "boolean":
            control = NSSwitch()
        case "enum":
            let popup = NSPopUpButton()
            popup.addItems(withTitles: input.options)
            control = popup
        default:
            let field = NSTextField(string: "")
            field.placeholderString = input.type == "file" || input.type == "directory"
                ? "Path relative to the working folder"
                : input.required ? "Required" : "Optional"
            field.widthAnchor.constraint(equalToConstant: 420).isActive = true
            control = field
        }
        inputControls[input.id] = control
        let row = NSStackView(views: [label, control])
        row.spacing = 12
        row.alignment = .centerY
        return row
    }

    private func button(_ title: String, _ action: Selector) -> NSButton {
        let value = NSButton(title: title, target: self, action: action)
        value.bezelStyle = .rounded
        return value
    }

    private func renderGrant() {
        if let grant = activation.grant, activation.grantStatus == "active" {
            grantLabel.stringValue = [
                "Active access — review or revoke this exact grant below.",
                "Folder: \(grant.rootPath)",
                "Models: \(grant.providers.isEmpty ? "none" : grant.providers.joined(separator: ", "))",
                "Read: \(grant.readPatterns.isEmpty ? "none" : grant.readPatterns.joined(separator: ", "))",
                "Write: \(grant.writePatterns.isEmpty ? "none" : grant.writePatterns.joined(separator: ", "))",
                "Budget: \(grant.modelBudget.maxModelCalls) model calls, \(grant.modelBudget.maxFrontierCalls) frontier calls",
            ].joined(separator: "\n")
        } else {
            let request = activation.grantRequest
            grantLabel.stringValue = [
                "Selecting a folder grants this workflow only the access listed below.",
                "Folder: choose one exact local folder",
                "Models: \(request.modelRoutes.isEmpty ? "none" : request.modelRoutes.joined(separator: ", "))",
                "Read: \(request.readPatterns.isEmpty ? "none" : request.readPatterns.joined(separator: ", "))",
                "Write: \(request.writePatterns.isEmpty ? "none" : request.writePatterns.joined(separator: ", "))",
                "Budget: \(request.modelBudget.maxModelCalls) model calls, \(request.modelBudget.maxFrontierCalls) frontier calls",
            ].joined(separator: "\n")
        }
        let active = activation.grantStatus == "active"
        grantButton.isHidden = active
        revokeButton.isHidden = !active
        runButton.isEnabled = active
    }

    private func renderControls(state: String?) {
        pauseButton.isEnabled = state == "running"
        resumeButton.isEnabled = ["paused", "interrupted"].contains(state ?? "")
        stopButton.isEnabled = state != nil
            && !["completed", "stopped", "platform_corrupt"].contains(state!)
    }

    @objc private func chooseFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let folder = panel.url else { return }
        Task {
            do {
                let snapshot = try await client.grant(request, folder: folder)
                apply(snapshot)
            } catch { show(error) }
        }
    }

    @objc private func runWorkflow() {
        do {
            let values = try inputValues()
            Task {
                do { apply(try await client.run(request, inputs: values)) }
                catch { show(error) }
            }
        } catch { show(error) }
    }

    @objc private func pauseWorkflow() { control("pause") }
    @objc private func resumeWorkflow() { control("resume") }
    @objc private func stopWorkflow() { control("stop") }
    @objc private func revokeGrant() { control("revoke") }

    private func control(_ action: String) {
        Task {
            do { apply(try await client.control(action, request: request)) }
            catch { show(error) }
        }
    }

    @objc private func refreshStatus() {
        guard activation.grantStatus == "active" else { return }
        Task {
            do { apply(try await client.status(request)) }
            catch { show(error) }
        }
    }

    private func inputValues() throws -> [String: Any] {
        var values: [String: Any] = [:]
        for input in activation.inputs {
            guard let control = inputControls[input.id] else { continue }
            if let toggle = control as? NSSwitch {
                values[input.id] = toggle.state == .on
            } else if let popup = control as? NSPopUpButton {
                values[input.id] = popup.titleOfSelectedItem ?? ""
            } else if let field = control as? NSTextField {
                if field.stringValue.isEmpty && !input.required { continue }
                if input.type == "integer" {
                    guard let value = Int(field.stringValue) else {
                        throw LocalMaxxingRuntimeActivationError.policyMismatch(
                            "input.\(input.id)"
                        )
                    }
                    values[input.id] = value
                } else {
                    values[input.id] = field.stringValue
                }
            }
        }
        return values
    }

    private func apply(_ snapshot: LocalMaxxingRuntimeWorkflowSnapshot) {
        activation = snapshot.activation
        renderGrant()
        let state = snapshot.engineState?.workflowState
            ?? snapshot.runtimeState?.status
        statusLabel.stringValue = state.map { "Run state: \($0)" }
            ?? "Not started"
        if let engine = snapshot.engineState {
            let completed = engine.nodes.filter { $0.status == "completed" }.count
            progressLabel.stringValue = "\(completed) of \(engine.nodes.count) nodes complete · event \(engine.lastSequence)"
            if !engine.waitReason.isEmpty {
                statusLabel.stringValue += "\nWaiting: \(engine.waitReason)"
            }
        } else {
            progressLabel.stringValue = ""
        }
        renderControls(state: state)
        renderOutputs(snapshot.outputs ?? [])
    }

    private func renderOutputs(
        _ outputs: [LocalMaxxingRuntimeWorkflowResolvedOutput]
    ) {
        for view in outputStack.arrangedSubviews {
            outputStack.removeArrangedSubview(view)
            view.removeFromSuperview()
        }
        if outputs.isEmpty {
            outputStack.addArrangedSubview(
                NSTextField(labelWithString: "No outputs are available yet.")
            )
            return
        }
        for output in outputs {
            let label = NSTextField(
                labelWithString: "\(output.description.isEmpty ? output.id : output.description) · \(output.available ? "available" : "pending")"
            )
            if let revealPath = output.revealPath, output.available {
                let reveal = NSButton(
                    title: "Reveal",
                    target: self,
                    action: #selector(revealOutput(_:))
                )
                reveal.identifier = NSUserInterfaceItemIdentifier(revealPath)
                outputStack.addArrangedSubview(NSStackView(views: [label, reveal]))
            } else {
                outputStack.addArrangedSubview(label)
            }
        }
    }

    @objc private func revealOutput(_ sender: NSButton) {
        guard let path = sender.identifier?.rawValue else { return }
        NSWorkspace.shared.activateFileViewerSelecting([
            URL(fileURLWithPath: path)
        ])
    }

    private func show(_ error: Error) {
        statusLabel.stringValue = error.localizedDescription
        statusLabel.textColor = .systemRed
    }
}
