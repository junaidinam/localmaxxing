import Foundation
import Darwin

enum LocalMaxxingRuntimeActivationError: Error, Equatable, LocalizedError {
    case invalidResponse
    case responseTooLarge
    case rejected(String)
    case preparationFailure(code: String, reason: String, field: String, build: String)
    case commandFailed(Int32)
    case timedOut
    case policyMismatch(String)

    var errorDescription: String? {
        switch self {
        case .invalidResponse:
            return "Runtime returned an invalid activation response."
        case .responseTooLarge:
            return "Runtime returned an oversized activation response."
        case .rejected(let code):
            return "This application could not be opened (\(code))."
        case .preparationFailure(let code, let reason, let field, let build):
            return "Runtime preparation failed: \(reason) [\(field)]. Code: \(code). Reader: \(build)."
        case .commandFailed(let status):
            return "Runtime preparation exited with status \(status)."
        case .timedOut:
            return "Runtime preparation exceeded its safety deadline."
        case .policyMismatch(let field):
            return "The prepared application failed its \(field) policy."
        }
    }
}

struct LocalMaxxingRuntimeActivationWindow: Decodable, Equatable, Sendable {
    let width: Int
    let height: Int
    let minimumWidth: Int
    let minimumHeight: Int

    enum CodingKeys: String, CodingKey {
        case width
        case height
        case minimumWidth = "minimum_width"
        case minimumHeight = "minimum_height"
    }
}

struct LocalMaxxingRuntimeActivationArtifact: Decodable, Equatable, Sendable {
    let artifactID: String
    let role: String
    let presentationRole: String
    let path: String
    let mediaType: String
    let sha256: String
    let sizeBytes: Int

    enum CodingKeys: String, CodingKey {
        case artifactID = "artifact_id"
        case role
        case presentationRole = "presentation_role"
        case path
        case mediaType = "media_type"
        case sha256
        case sizeBytes = "size_bytes"
    }
}

struct LocalMaxxingRuntimePythonFileGrant: Decodable, Equatable, Sendable {
    let grantID: String
    let operation: String
    let mediaTypes: [String]
    let extensions: [String]
    let maxSizeBytes: Int

    enum CodingKeys: String, CodingKey {
        case grantID = "grant_id"
        case operation
        case mediaTypes = "media_types"
        case extensions
        case maxSizeBytes = "max_size_bytes"
    }
}

struct LocalMaxxingRuntimePythonHandlerActivation: Decodable, Equatable, Sendable {
    let handlerEntryPath: String
    let handlerSourcePaths: [String]
    let handlerMethods: [String]
    let requiredPythonModules: [String]
    let requiredRuntimeServices: [String]
    let fileGrants: [LocalMaxxingRuntimePythonFileGrant]
    let bridgeProfile: String
    let bridgeClientPath: String
    let bridgeClientSHA256: String
    let helperTransport: String
    let helperNetworkPolicy: String
    let pythonCapabilityManifestSHA256: String
    let minimumRuntimeVersion: String
    let publisherIdentitySHA256: String
    let adoptionPolicy: String
    let signatureAlgorithm: String
    let signingRequestSHA256: String
    let signingRequestCanonicalBase64: String
    let publisherPublicKeyBase64: String
    let signatureBase64: String
    let dataMode: String
    let migrationPolicy: String

    enum CodingKeys: String, CodingKey {
        case handlerEntryPath = "handler_entry_path"
        case handlerSourcePaths = "handler_source_paths"
        case handlerMethods = "handler_methods"
        case requiredPythonModules = "required_python_modules"
        case requiredRuntimeServices = "required_runtime_services"
        case fileGrants = "file_grants"
        case bridgeProfile = "bridge_profile"
        case bridgeClientPath = "bridge_client_path"
        case bridgeClientSHA256 = "bridge_client_sha256"
        case helperTransport = "helper_transport"
        case helperNetworkPolicy = "helper_network_policy"
        case pythonCapabilityManifestSHA256 = "python_capability_manifest_sha256"
        case minimumRuntimeVersion = "minimum_runtime_version"
        case publisherIdentitySHA256 = "publisher_identity_sha256"
        case adoptionPolicy = "adoption_policy"
        case signatureAlgorithm = "signature_algorithm"
        case signingRequestSHA256 = "signing_request_sha256"
        case signingRequestCanonicalBase64 = "signing_request_canonical_base64"
        case publisherPublicKeyBase64 = "publisher_public_key_base64"
        case signatureBase64 = "signature_base64"
        case dataMode = "data_mode"
        case migrationPolicy = "migration_policy"
    }
}

struct LocalMaxxingRuntimeActivation: Decodable, Equatable, Sendable {
    let schemaVersion: Int
    let canonicalArtifactPath: String
    let artifactSHA256: String
    let cachePath: String
    let cacheManifestSHA256: String
    let resourceNamespace: String
    let contentRootPath: String
    let entryResourcePath: String
    let appID: String
    let name: String
    let version: String
    let artifactRole: String
    let readiness: String
    let productReady: Bool
    let legacyRole: Bool
    let runtimeKind: String
    let launchMode: String
    let resourceTransport: String
    let navigationPolicy: String
    let networkPolicy: String
    let filesystemPolicy: String
    let window: LocalMaxxingRuntimeActivationWindow
    let acceptanceWorkflows: [String]
    let cacheReused: Bool
    let documentKind: String?
    let presentationProfile: String?
    let primaryArtifactID: String?
    let artifacts: [LocalMaxxingRuntimeActivationArtifact]?
    let pythonHandler: LocalMaxxingRuntimePythonHandlerActivation?
    var staticRecords: LocalMaxxingRuntimeStaticRecordsActivation? = nil

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case canonicalArtifactPath = "canonical_artifact_path"
        case artifactSHA256 = "artifact_sha256"
        case cachePath = "cache_path"
        case cacheManifestSHA256 = "cache_manifest_sha256"
        case resourceNamespace = "resource_namespace"
        case contentRootPath = "content_root_path"
        case entryResourcePath = "entry_resource_path"
        case appID = "app_id"
        case name
        case version
        case artifactRole = "artifact_role"
        case readiness
        case productReady = "product_ready"
        case legacyRole = "legacy_role"
        case runtimeKind = "runtime_kind"
        case launchMode = "launch_mode"
        case resourceTransport = "resource_transport"
        case navigationPolicy = "navigation_policy"
        case networkPolicy = "network_policy"
        case filesystemPolicy = "filesystem_policy"
        case window
        case acceptanceWorkflows = "acceptance_workflows"
        case cacheReused = "cache_reused"
        case documentKind = "document_kind"
        case presentationProfile = "presentation_profile"
        case primaryArtifactID = "primary_artifact_id"
        case artifacts
        case pythonHandler = "python_handler"
        case staticRecords = "static_records"
    }

    var cacheURL: URL { URL(fileURLWithPath: cachePath).standardizedFileURL }
    var contentRootURL: URL {
        URL(fileURLWithPath: contentRootPath).standardizedFileURL
    }
    var entryResourceURL: URL {
        var components = URLComponents()
        components.scheme = "app-resource"
        components.host = resourceNamespace
        components.percentEncodedPath = "/" + entryResourcePath
            .split(separator: "/", omittingEmptySubsequences: false)
            .map {
                String($0).addingPercentEncoding(
                    withAllowedCharacters:
                        .urlPathAllowed.subtracting(
                            CharacterSet(charactersIn: "/?#%")
                        )
                ) ?? ""
            }
            .joined(separator: "/")
        return components.url!
    }

    var isPortableOutcome: Bool { documentKind == "portable_outcome" }
    var isPythonHandler: Bool { runtimeKind == "python_handler_web" }
    var isStaticRecords: Bool { runtimeKind == "static_records_web" }

    var primaryArtifactURL: URL {
        contentRootURL.appendingPathComponent(entryResourcePath).standardizedFileURL
    }

    func validate(
        for request: LocalMaxxingRuntimeDocumentRequest,
        stagedArtifactURL: URL? = nil
    ) throws {
        let expectedArtifactURL = (
            stagedArtifactURL ?? request.url
        ).standardizedFileURL
        let expectedRole = [
            "project_shell": "project_created",
            "generated_preview": "verified_preview",
            "product_candidate": "verification_passed",
            "generated_application": "product_ready",
            "outcome_preview": "verified_preview",
            "published_outcome": "product_ready",
        ]
        var checks: [(Bool, String)] = [
            (schemaVersion == (isStaticRecords ? 3 : 2), "schema_version"),
            ((staticRecords != nil) == isStaticRecords, "static_records"),
            (Self.isSHA256(artifactSHA256), "artifact_sha256"),
            (Self.isSHA256(cacheManifestSHA256), "cache_manifest_sha256"),
            (resourceNamespace == artifactSHA256, "resource_namespace"),
            (
                URL(fileURLWithPath: canonicalArtifactPath).standardizedFileURL
                    == expectedArtifactURL,
                "canonical_artifact_path"
            ),
            (cacheURL.lastPathComponent == artifactSHA256, "cache_path"),
            (
                contentRootURL.path
                    == cacheURL.appendingPathComponent(
                        "content", isDirectory: true
                    ).standardizedFileURL.path,
                "content_root_path"
            ),
            (Self.isSafeRelativePath(entryResourcePath), "entry_resource_path"),
            (expectedRole[artifactRole] == readiness, "readiness"),
            (
                productReady
                    == (artifactRole == "generated_application"
                        || artifactRole == "published_outcome"),
                "product_ready"
            ),
            (!legacyRole || artifactRole == "project_shell", "legacy_role"),
            (!appID.isEmpty && !name.isEmpty && !version.isEmpty, "identity"),
            (
                window.width >= 320 && window.width <= 7_680
                    && window.minimumWidth >= 320
                    && window.minimumWidth <= window.width,
                "window_width"
            ),
            (
                window.height >= 240 && window.height <= 4_320
                    && window.minimumHeight >= 240
                    && window.minimumHeight <= window.height,
                "window_height"
            ),
        ]
        if isPortableOutcome {
            let supported = LocalMaxxingRuntimeRendererRegistry.supportedProfiles
            let primary = artifacts?.first(where: {
                $0.artifactID == primaryArtifactID
            })
            checks.append(contentsOf: [
                (runtimeKind == "portable_outcome", "runtime_kind"),
                (launchMode == "native_renderer", "launch_mode"),
                (resourceTransport == "sealed-cache", "resource_transport"),
                (navigationPolicy == "passive-content-only", "navigation_policy"),
                (networkPolicy == "none", "network_policy"),
                (filesystemPolicy == "read-only-payload", "filesystem_policy"),
                (presentationProfile.map(supported.contains) == true, "presentation_profile"),
                (primaryArtifactID?.isEmpty == false, "primary_artifact_id"),
                (artifacts?.isEmpty == false, "artifacts"),
                (primary?.path == entryResourcePath, "primary_artifact_path"),
                (
                    artifacts?.allSatisfy {
                        Self.isSafeRelativePath($0.path)
                            && Self.isSHA256($0.sha256)
                            && $0.sizeBytes >= 0
                            && $0.sizeBytes <= 32 * 1_024 * 1_024
                    } == true,
                    "artifacts"
                ),
            ])
        } else if isPythonHandler {
            let candidate = pythonHandler
            checks.append(contentsOf: [
                (runtimeKind == "python_handler_web", "runtime_kind"),
                (launchMode == "runtime_brokered_helper", "launch_mode"),
                (resourceTransport == "app-resource", "resource_transport"),
                (navigationPolicy == "packaged-content-only", "navigation_policy"),
                (networkPolicy == "none", "network_policy"),
                (filesystemPolicy == "runtime-brokered-only", "filesystem_policy"),
                (candidate != nil, "python_handler"),
                (candidate?.bridgeProfile == "window-lmx-call-v1", "bridge_profile"),
                (candidate?.helperTransport == "bounded-ipc-v1", "helper_transport"),
                (candidate?.helperNetworkPolicy == "none", "helper_network_policy"),
                (candidate?.signatureAlgorithm == "ed25519-v1", "signature_algorithm"),
                (
                    candidate?.adoptionPolicy == "per-install-or-explicit-adoption-v1",
                    "adoption_policy"
                ),
                (candidate?.handlerMethods.isEmpty == false, "handler_methods"),
                (
                    candidate?.requiredRuntimeServices.contains("handler.invoke.v1") == true,
                    "required_runtime_services"
                ),
                (
                    candidate?.fileGrants.allSatisfy {
                        $0.grantID.range(
                            of: #"^[A-Za-z][A-Za-z0-9._-]{0,127}$"#,
                            options: .regularExpression
                        ) != nil
                            && $0.operation == "selected-file-read-v1"
                            && !$0.mediaTypes.isEmpty
                            && $0.mediaTypes.count == Set($0.mediaTypes).count
                            && $0.mediaTypes.allSatisfy {
                                $0.range(
                                    of: #"^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$"#,
                                    options: .regularExpression
                                ) != nil
                            }
                            && !$0.extensions.isEmpty
                            && $0.extensions.count == Set($0.extensions).count
                            && $0.extensions.allSatisfy {
                                $0.range(
                                    of: #"^\.[a-z0-9][a-z0-9.+-]{0,30}$"#,
                                    options: .regularExpression
                                ) != nil
                            }
                            && $0.maxSizeBytes > 0
                            && $0.maxSizeBytes <= 128 * 1_024 * 1_024
                    } == true,
                    "file_grants"
                ),
                (
                    candidate.map {
                        $0.fileGrants.map(\.grantID).count
                            == Set($0.fileGrants.map(\.grantID)).count
                    } == true,
                    "file_grant_ids"
                ),
                (
                    candidate.map {
                        Self.isSHA256($0.bridgeClientSHA256)
                            && Self.isSHA256($0.pythonCapabilityManifestSHA256)
                            && Self.isSHA256($0.publisherIdentitySHA256)
                            && Self.isSHA256($0.signingRequestSHA256)
                    } == true,
                    "python_handler_digests"
                ),
            ])
        } else {
            checks.append(contentsOf: [
                (runtimeKind == "static_web" || isStaticRecords, "runtime_kind"),
                (launchMode == "embedded_webview", "launch_mode"),
                (resourceTransport == "app-resource", "resource_transport"),
                (navigationPolicy == "packaged-content-only", "navigation_policy"),
                (networkPolicy == "none", "network_policy"),
                (filesystemPolicy == "app-data-only", "filesystem_policy"),
                (!acceptanceWorkflows.isEmpty, "acceptance_workflows"),
                (pythonHandler == nil, "python_handler"),
            ])
        }
        if let candidate = staticRecords {
            checks.append(contentsOf: [
                (Self.isSHA256(candidate.capabilityManifestSHA256) && Self.isSHA256(candidate.bridgeClientSHA256), "static_records_digests"),
                (Self.isSafeRelativePath(candidate.bridgeClientPath) && candidate.bridgeClientPath.hasPrefix("content/"), "static_records_bridge_path"),
                (candidate.dataSchemaVersion > 0 && candidate.dataSchemaVersion <= 1_000_000, "static_records_data_version"),
                ((candidate.dataMode == "ephemeral" && candidate.migrationPolicy == "none") ||
                 (candidate.dataMode == "runtime-static-records-v1" && candidate.migrationPolicy == "forward-only-json-v1"), "static_records_data_policy")
            ])
        }
        if let failed = checks.first(where: { !$0.0 }) {
            throw LocalMaxxingRuntimeActivationError.policyMismatch(failed.1)
        }
    }

    static func isSHA256(_ value: String) -> Bool {
        value.count == 64
            && value.allSatisfy { "0123456789abcdef".contains($0) }
    }

    static func isSafeRelativePath(_ value: String) -> Bool {
        guard !value.isEmpty, !value.hasPrefix("/"),
              !value.contains("\\"), !value.contains("\0") else {
            return false
        }
        return value.split(
            separator: "/",
            omittingEmptySubsequences: false
        ).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }
}

private struct LocalMaxxingRuntimeActivationEnvelope: Decodable {
    let schemaVersion: Int
    let runtime: String
    let ok: Bool
    let activation: LocalMaxxingRuntimeActivation?
    let error: Failure?

    struct Failure: Decodable {
        let code: String
        let reason: String?
        let field: String?
    }

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case runtime
        case ok
        case activation
        case error
    }
}

struct LocalMaxxingRuntimeCommandPlan: Equatable, Sendable {
    let executableURL: URL
    let arguments: [String]
    let environment: [String: String]
}

struct LocalMaxxingRuntimeCommandResult: Equatable, Sendable {
    let exitCode: Int32
    let output: Data
}

@MainActor
final class LocalMaxxingRuntimeActivationClient {
    nonisolated static let maximumResponseBytes = 2 * 1_024 * 1_024
    nonisolated static let commandTimeout: TimeInterval = 30
    private let environment: [String: String]
    private let cacheRootURL: URL?
    private let bundledExecutableURL: URL?

    init(
        environment: [String: String] = ProcessInfo.processInfo.environment,
        cacheRootURL: URL? = nil,
        bundledExecutableURL: URL? =
            LocalMaxxingRuntimeActivationClient.bundledRuntimeExecutableURL()
    ) {
        self.environment = Self.safeEnvironment(environment)
        self.cacheRootURL = cacheRootURL
        self.bundledExecutableURL = bundledExecutableURL
    }

    func commandPlan(
        for request: LocalMaxxingRuntimeDocumentRequest
    ) throws -> LocalMaxxingRuntimeCommandPlan {
        let selectedCache = try cacheRootURL ?? Self.defaultCacheRootURL()
        let arguments = [
            "prepare-open",
            request.url.path,
            "--cache-root",
            selectedCache.path,
            "--json",
        ]
        if let bundledExecutableURL {
            return LocalMaxxingRuntimeCommandPlan(
                executableURL: bundledExecutableURL,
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
    ) async throws -> LocalMaxxingRuntimeActivation {
        let result = try await Self.run(commandPlan(for: request))
        guard result.output.count <= Self.maximumResponseBytes else {
            throw LocalMaxxingRuntimeActivationError.responseTooLarge
        }
        let envelope: LocalMaxxingRuntimeActivationEnvelope
        do {
            envelope = try JSONDecoder().decode(
                LocalMaxxingRuntimeActivationEnvelope.self,
                from: result.output
            )
        } catch {
            throw LocalMaxxingRuntimeActivationError.invalidResponse
        }
        guard result.exitCode == 0, envelope.schemaVersion == 1,
              envelope.runtime == "LocalMaxxing Runtime", envelope.ok,
              let activation = envelope.activation else {
            if let code = envelope.error?.code {
                if let reason = envelope.error?.reason {
                    func safe(_ text: String) -> String {
                        String(text.filter { $0.isASCII && ($0.isLetter || $0.isNumber || "_.:-".contains($0)) }.prefix(160))
                    }
                    throw LocalMaxxingRuntimeActivationError.preparationFailure(
                        code: safe(code), reason: safe(reason), field: safe(envelope.error?.field ?? "unknown"),
                        build: safe(Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "development"))
                }
                throw LocalMaxxingRuntimeActivationError.rejected(code)
            }
            throw LocalMaxxingRuntimeActivationError.commandFailed(result.exitCode)
        }
        try activation.validate(for: request)
        return activation
    }

    static func safeEnvironment(_ source: [String: String]) -> [String: String] {
        ["HOME", "LANG", "LC_ALL", "PATH", "TMPDIR", "USER"].reduce(
            into: [:]
        ) { output, key in
            if let value = source[key], !value.isEmpty {
                output[key] = value
            }
        }
    }

    static func defaultCacheRootURL() throws -> URL {
        try LocalMaxxingRuntimeStorage.directory("runs/localmaxxing/cache/generated-apps")
    }

    static func bundledRuntimeExecutableURL() -> URL? {
        if let auxiliary = Bundle.main.url(
            forAuxiliaryExecutable: "localmaxxing-runtime"
        ) {
            return auxiliary
        }
        let candidate = Bundle.main.resourceURL?
            .appendingPathComponent(
                "localmaxxing-runtime-core",
                isDirectory: true
            )
            .appendingPathComponent("localmaxxing-runtime")
        guard let candidate, FileManager.default.isExecutableFile(
            atPath: candidate.path
        ) else {
            return nil
        }
        return candidate
    }

    static func run(
        _ plan: LocalMaxxingRuntimeCommandPlan
    ) async throws -> LocalMaxxingRuntimeCommandResult {
        try await Task.detached(priority: .userInitiated) {
            let process = Process()
            process.executableURL = plan.executableURL
            process.arguments = plan.arguments
            process.environment = plan.environment
            let output = Pipe()
            process.standardOutput = output
            process.standardError = FileHandle.nullDevice
            try process.run()
            output.fileHandleForWriting.closeFile()
            let fd = output.fileHandleForReading.fileDescriptor
            defer { output.fileHandleForReading.closeFile() }
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            var captured = Data()
            func drain() throws {
                var buffer = [UInt8](repeating: 0, count: 16384)
                while true {
                    let count = Darwin.read(fd, &buffer, buffer.count)
                    if count <= 0 { return }
                    guard captured.count + count <= maximumResponseBytes else {
                        throw LocalMaxxingRuntimeActivationError.responseTooLarge
                    }
                    captured.append(contentsOf: buffer.prefix(count))
                }
            }
            defer {
                // A stuck/oversized child must not turn cleanup into another wait.
                if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            }
            let deadline = Date().addingTimeInterval(commandTimeout)
            while process.isRunning && Date() < deadline && !Task.isCancelled {
                try drain()
                try await Task.sleep(nanoseconds: 20_000_000)
            }
            if process.isRunning {
                process.terminate()
                throw LocalMaxxingRuntimeActivationError.timedOut
            }
            try drain()
            return LocalMaxxingRuntimeCommandResult(
                exitCode: process.terminationStatus,
                output: captured
            )
        }.value
    }
}
