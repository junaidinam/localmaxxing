import Darwin
import Foundation

enum LocalMaxxingRuntimeLaunchProbeError: Error, Equatable, LocalizedError {
    case duplicateArgument
    case proofPathMissing
    case proofPathInvalid
    case proofParentInvalid
    case proofAlreadyExists
    case proofWriteFailed
    case useArgumentsIncomplete
    case usePhaseInvalid

    var errorDescription: String? {
        switch self {
        case .duplicateArgument:
            return "Runtime launch-proof arguments were repeated."
        case .proofPathMissing:
            return "Runtime launch proof needs an absolute output path."
        case .proofPathInvalid:
            return "Runtime launch proof did not match the artifact digest."
        case .proofParentInvalid:
            return "Runtime launch-proof parent is not a safe directory."
        case .proofAlreadyExists:
            return "Runtime launch proof will not replace an existing path."
        case .proofWriteFailed:
            return "Runtime launch proof could not be written durably."
        case .useArgumentsIncomplete:
            return "Runtime use-proof arguments were incomplete."
        case .usePhaseInvalid:
            return "Runtime use-proof phase was invalid."
        }
    }
}

struct LocalMaxxingRuntimeLaunchEvidence: Codable, Equatable, Sendable {
    let schemaVersion: Int
    let kind: String
    let outcome: String
    let artifactSHA256: String
    let resourceNamespace: String
    let appID: String
    let name: String
    let version: String
    let runtimeKind: String
    let entryResourcePath: String
    let resourceTransport: String
    let navigationPolicy: String
    let networkPolicy: String
    let cacheReused: Bool
    let studioStarted: Bool
    let studioWindowVisible: Bool
    let generatedWindowCount: Int
    let generatedChildCount: Int
    let hostPID: Int32
    let readyAt: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case kind
        case outcome
        case artifactSHA256 = "artifact_sha256"
        case resourceNamespace = "resource_namespace"
        case appID = "app_id"
        case name
        case version
        case runtimeKind = "runtime_kind"
        case entryResourcePath = "entry_resource_path"
        case resourceTransport = "resource_transport"
        case navigationPolicy = "navigation_policy"
        case networkPolicy = "network_policy"
        case cacheReused = "cache_reused"
        case studioStarted = "studio_started"
        case studioWindowVisible = "studio_window_visible"
        case generatedWindowCount = "generated_window_count"
        case generatedChildCount = "generated_child_count"
        case hostPID = "host_pid"
        case readyAt = "ready_at"
    }
}

final class LocalMaxxingRuntimeLaunchProbe: Sendable {
    static let proofArgument = "--localmaxxing-generated-app-launch-proof"
    static let closeAfterReadyArgument =
        "--localmaxxing-generated-app-close-after-ready"
    static let usePlanArgument = "--localmaxxing-generated-app-use-plan"
    static let usePlanSHA256Argument =
        "--localmaxxing-generated-app-use-plan-sha256"
    static let usePhaseArgument = "--localmaxxing-generated-app-use-phase"
    static let useProofArgument = "--localmaxxing-generated-app-use-proof"
    static let useFixtureArgument =
        "--localmaxxing-generated-app-use-fixture"
    static let closeAfterUseArgument =
        "--localmaxxing-generated-app-close-after-use"
    static let pythonQualificationArgument =
        "--localmaxxing-python-qualification-proof"

    let requestedProofPath: String?
    let closeAfterReady: Bool
    let useRequest: LocalMaxxingRuntimeUseRequest?
    let closeAfterUse: Bool
    let pythonQualificationProof: Bool

    /// Only self-closing automation suppresses presentation. A launch-proof
    /// request without auto-close remains available for visible debugging.
    static func runsInBackground(_ arguments: [String]) -> Bool {
        arguments.contains(closeAfterReadyArgument)
            || arguments.contains(closeAfterUseArgument)
    }

    var runsInBackground: Bool { closeAfterReady || closeAfterUse }

    var controlResourceURLs: Set<URL> {
        var result: Set<URL> = []
        if let requestedProofPath {
            result.insert(
                URL(fileURLWithPath: requestedProofPath)
                    .deletingLastPathComponent().standardizedFileURL
            )
        }
        if let useRequest {
            result.insert(
                URL(fileURLWithPath: useRequest.planPath).standardizedFileURL
            )
            result.insert(
                URL(fileURLWithPath: useRequest.proofPath)
                    .deletingLastPathComponent().standardizedFileURL
            )
            for path in useRequest.fixturePaths.values {
                let fixtureURL = URL(fileURLWithPath: path).standardizedFileURL
                result.insert(fixtureURL.deletingLastPathComponent())
                result.insert(fixtureURL)
            }
        }
        return result
    }

    init(arguments: [String]) throws {
        let proofIndices = arguments.indices.filter {
            arguments[$0] == Self.proofArgument
        }
        let closeCount = arguments.filter {
            $0 == Self.closeAfterReadyArgument
        }.count
        let usePlanIndices = arguments.indices.filter {
            arguments[$0] == Self.usePlanArgument
        }
        let usePhaseIndices = arguments.indices.filter {
            arguments[$0] == Self.usePhaseArgument
        }
        let usePlanSHA256Indices = arguments.indices.filter {
            arguments[$0] == Self.usePlanSHA256Argument
        }
        let useProofIndices = arguments.indices.filter {
            arguments[$0] == Self.useProofArgument
        }
        let useFixtureIndices = arguments.indices.filter {
            arguments[$0] == Self.useFixtureArgument
        }
        let closeAfterUseCount = arguments.filter {
            $0 == Self.closeAfterUseArgument
        }.count
        let pythonQualificationCount = arguments.filter {
            $0 == Self.pythonQualificationArgument
        }.count
        guard proofIndices.count <= 1, closeCount <= 1,
              usePlanIndices.count <= 1, usePhaseIndices.count <= 1,
              usePlanSHA256Indices.count <= 1,
              useProofIndices.count <= 1, useFixtureIndices.count <= 64,
              closeAfterUseCount <= 1, pythonQualificationCount <= 1 else {
            throw LocalMaxxingRuntimeLaunchProbeError.duplicateArgument
        }
        if let proofIndex = proofIndices.first {
            guard arguments.indices.contains(proofIndex + 1) else {
                throw LocalMaxxingRuntimeLaunchProbeError.proofPathMissing
            }
            let selected = arguments[proofIndex + 1]
            guard selected.hasPrefix("/"), !selected.contains("\0") else {
                throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
            }
            requestedProofPath = selected
        } else {
            guard closeCount == 0 else {
                throw LocalMaxxingRuntimeLaunchProbeError.proofPathMissing
            }
            requestedProofPath = nil
        }
        closeAfterReady = closeCount == 1
        closeAfterUse = closeAfterUseCount == 1
        pythonQualificationProof = pythonQualificationCount == 1

        let useArgumentCount = usePlanIndices.count
            + usePlanSHA256Indices.count + usePhaseIndices.count
            + useProofIndices.count + useFixtureIndices.count
            + closeAfterUseCount + pythonQualificationCount
        if useArgumentCount == 0 {
            useRequest = nil
        } else {
            guard usePlanIndices.count == 1, usePlanSHA256Indices.count == 1,
                  usePhaseIndices.count == 1,
                  useProofIndices.count == 1, closeAfterUseCount == 1,
                  let planIndex = usePlanIndices.first,
                  let planSHA256Index = usePlanSHA256Indices.first,
                  let phaseIndex = usePhaseIndices.first,
                  let useProofIndex = useProofIndices.first,
                  arguments.indices.contains(planIndex + 1),
                  arguments.indices.contains(planSHA256Index + 1),
                  arguments.indices.contains(phaseIndex + 1),
                  arguments.indices.contains(useProofIndex + 1)
            else {
                throw LocalMaxxingRuntimeLaunchProbeError.useArgumentsIncomplete
            }
            let planPath = arguments[planIndex + 1]
            let planSHA256 = arguments[planSHA256Index + 1]
            let useProofPath = arguments[useProofIndex + 1]
            guard planPath.hasPrefix("/"), useProofPath.hasPrefix("/"),
                  !planPath.contains("\0"), !useProofPath.contains("\0")
            else {
                throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
            }
            guard let phase = LocalMaxxingRuntimeUsePhase(
                rawValue: arguments[phaseIndex + 1]
            ) else {
                throw LocalMaxxingRuntimeLaunchProbeError.usePhaseInvalid
            }
            guard LocalMaxxingRuntimeActivation.isSHA256(planSHA256) else {
                throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
            }
            var fixturePaths: [String: String] = [:]
            for fixtureIndex in useFixtureIndices {
                guard arguments.indices.contains(fixtureIndex + 1),
                      arguments.indices.contains(fixtureIndex + 2) else {
                    throw LocalMaxxingRuntimeLaunchProbeError.useArgumentsIncomplete
                }
                let fixtureID = arguments[fixtureIndex + 1]
                let fixturePath = arguments[fixtureIndex + 2]
                guard fixtureID.range(
                    of: #"^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$"#,
                    options: .regularExpression
                ) != nil,
                      LocalMaxxingRuntimeUsePlan.isCanonicalAbsolutePath(
                          fixturePath
                      ),
                      fixturePaths[fixtureID] == nil else {
                    throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
                }
                fixturePaths[fixtureID] = fixturePath
            }
            useRequest = LocalMaxxingRuntimeUseRequest(
                planPath: planPath,
                planTransportSHA256: planSHA256,
                proofPath: useProofPath,
                phase: phase,
                fixturePaths: fixturePaths
            )
        }
    }

    static func configured(
        arguments: [String]
    ) throws -> LocalMaxxingRuntimeLaunchProbe? {
        guard hasProbeArguments(arguments) else {
            return nil
        }
        return try LocalMaxxingRuntimeLaunchProbe(arguments: arguments)
    }

    static func hasProbeArguments(_ arguments: [String]) -> Bool {
        let hasProof = arguments.contains(proofArgument)
        let hasClose = arguments.contains(closeAfterReadyArgument)
        let hasUse = arguments.contains(usePlanArgument)
            || arguments.contains(usePlanSHA256Argument)
            || arguments.contains(usePhaseArgument)
            || arguments.contains(useProofArgument)
            || arguments.contains(useFixtureArgument)
            || arguments.contains(closeAfterUseArgument)
            || arguments.contains(pythonQualificationArgument)
        return hasProof || hasClose || hasUse
    }

    static func documentArguments(_ arguments: [String]) -> [String] {
        var documents: [String] = []
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument == LocalMaxxingRuntimeStorage.argument {
                index += 2
                continue
            }
            if argument == proofArgument {
                index += 2
                continue
            }
            if argument == closeAfterReadyArgument {
                index += 1
                continue
            }
            if argument == usePlanArgument
                || argument == usePlanSHA256Argument
                || argument == usePhaseArgument
                || argument == useProofArgument {
                index += 2
                continue
            }
            if argument == useFixtureArgument {
                index += 3
                continue
            }
            if argument == closeAfterUseArgument {
                index += 1
                continue
            }
            if argument == pythonQualificationArgument {
                index += 1
                continue
            }
            if URL(fileURLWithPath: argument).pathExtension.lowercased()
                    == LocalMaxxingRuntimeIdentity.documentExtension {
                documents.append(argument)
            }
            index += 1
        }
        return documents
    }

    /// A proof launch may receive restored or unrelated documents from Launch
    /// Services. Only the package named on the command line may be opened,
    /// so another file cannot fail this plan.
    static func admittedDocuments(
        _ urls: [URL],
        arguments: [String],
        proving: Bool
    ) -> [URL] {
        let normalized = urls.map(\.standardizedFileURL)
        guard proving else { return normalized }
        let expected = Set(documentArguments(arguments).map {
            URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL
        })
        guard !expected.isEmpty else { return [] }
        return normalized.filter {
            expected.contains($0.resolvingSymlinksInPath().standardizedFileURL)
        }
    }

    func recordReady(
        activation: LocalMaxxingRuntimeActivation,
        generatedWindowCount: Int,
        now: Date = Date(),
        processIdentifier: Int32 = ProcessInfo.processInfo.processIdentifier
    ) throws -> LocalMaxxingRuntimeLaunchEvidence {
        let proofURL = try validatedProofURL(
            artifactSHA256: activation.artifactSHA256
        )
        let evidence = LocalMaxxingRuntimeLaunchEvidence(
            schemaVersion: 1,
            kind: "localmaxxing_generated_app_launch",
            outcome: "ready",
            artifactSHA256: activation.artifactSHA256,
            resourceNamespace: activation.resourceNamespace,
            appID: activation.appID,
            name: activation.name,
            version: activation.version,
            runtimeKind: activation.runtimeKind,
            entryResourcePath: activation.entryResourcePath,
            resourceTransport: activation.resourceTransport,
            navigationPolicy: activation.navigationPolicy,
            networkPolicy: activation.networkPolicy,
            cacheReused: activation.cacheReused,
            studioStarted: false,
            studioWindowVisible: false,
            generatedWindowCount: generatedWindowCount,
            generatedChildCount: 0,
            hostPID: processIdentifier,
            readyAt: Self.timestamp(now)
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [
            .prettyPrinted, .sortedKeys, .withoutEscapingSlashes,
        ]
        var data = try encoder.encode(evidence)
        data.append(0x0a)
        try Self.writeExclusive(data, to: proofURL)
        return evidence
    }

    func recordFailure(
        _ error: Error,
        processIdentifier: Int32 = ProcessInfo.processInfo.processIdentifier
    ) throws {
        guard let requestedProofPath else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofPathMissing
        }
        let digest = URL(fileURLWithPath: requestedProofPath)
            .deletingPathExtension()
            .lastPathComponent
        let proofURL = try validatedProofURL(artifactSHA256: digest)
        let payload: [String: Any] = [
            "schema_version": 1,
            "kind": "localmaxxing_generated_app_launch",
            "outcome": "failed",
            "artifact_sha256": digest,
            "stage": "activation_or_resource",
            "reason": String(describing: type(of: error)),
            "host_pid": processIdentifier,
            "failed_at": Self.timestamp(Date()),
        ]
        var data: Data
        do {
            data = try JSONSerialization.data(
                withJSONObject: payload,
                options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            )
        } catch {
            throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed
        }
        data.append(0x0a)
        try Self.writeExclusive(data, to: proofURL)
    }

    private func validatedProofURL(artifactSHA256: String) throws -> URL {
        guard LocalMaxxingRuntimeActivation.isSHA256(artifactSHA256) else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
        }
        guard let requestedProofPath else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofPathMissing
        }
        let selected = URL(
            fileURLWithPath: requestedProofPath
        ).standardizedFileURL
        guard selected.path == requestedProofPath,
              selected.lastPathComponent == "\(artifactSHA256).json" else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofPathInvalid
        }
        let parent = selected.deletingLastPathComponent()
        let values: URLResourceValues
        do {
            values = try parent.resourceValues(forKeys: [
                .isAliasFileKey, .isDirectoryKey, .isSymbolicLinkKey,
            ])
        } catch {
            throw LocalMaxxingRuntimeLaunchProbeError.proofParentInvalid
        }
        guard values.isDirectory == true,
              values.isSymbolicLink != true,
              values.isAliasFile != true,
              Self.proofParentIsCanonical(parent)
        else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofParentInvalid
        }
        guard !FileManager.default.fileExists(atPath: selected.path) else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofAlreadyExists
        }
        return selected
    }

    static func proofParentIsCanonical(_ parent: URL) -> Bool {
        guard parent.isFileURL, parent.path.hasPrefix("/"),
              let pointer = Darwin.realpath(parent.path, nil) else {
            return false
        }
        defer { Darwin.free(pointer) }
        return String(cString: pointer) == parent.path
    }

    static func timestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [
            .withInternetDateTime, .withFractionalSeconds,
        ]
        return formatter.string(from: date)
    }

    static func writeExclusive(_ data: Data, to url: URL) throws {
        // The controller polls the final name. Publish only a complete, synced
        // file; O_EXCL on the final name exposes an empty/partial proof first.
        let pending = url.deletingLastPathComponent().appendingPathComponent(
            "." + url.lastPathComponent + "." + UUID().uuidString + ".pending"
        )
        let descriptor = Darwin.open(
            pending.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            S_IRUSR | S_IWUSR
        )
        guard descriptor >= 0 else {
            if errno == EEXIST {
                throw LocalMaxxingRuntimeLaunchProbeError.proofAlreadyExists
            }
            throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed
        }
        defer {
            Darwin.close(descriptor)
            Darwin.unlink(pending.path)
        }
        let wroteAll: Bool = data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else {
                return data.isEmpty
            }
            var offset = 0
            while offset < rawBuffer.count {
                let count = Darwin.write(
                    descriptor,
                    baseAddress.advanced(by: offset),
                    rawBuffer.count - offset
                )
                if count < 0 && errno == EINTR { continue }
                if count <= 0 {
                    return false
                }
                offset += count
            }
            return true
        }
        guard wroteAll, Darwin.fsync(descriptor) == 0 else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed
        }
        // Same-directory hard-link publication is atomic and refuses any
        // existing destination, including symlinks; rename would overwrite it.
        guard Darwin.link(pending.path, url.path) == 0 else {
            if errno == EEXIST {
                throw LocalMaxxingRuntimeLaunchProbeError.proofAlreadyExists
            }
            throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed
        }
        let directory = Darwin.open(url.deletingLastPathComponent().path, O_RDONLY | O_NOFOLLOW)
        guard directory >= 0 else { throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed }
        defer { Darwin.close(directory) }
        guard Darwin.fsync(directory) == 0 else {
            throw LocalMaxxingRuntimeLaunchProbeError.proofWriteFailed
        }
    }
}
