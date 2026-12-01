import CryptoKit
import Darwin
import Foundation

enum LocalMaxxingRuntimeWorkflowLaunchProbeError: Error, Equatable, LocalizedError {
    case duplicateArgument
    case proofPathMissing
    case proofPathInvalid
    case proofParentInvalid
    case proofAlreadyExists
    case proofWriteFailed

    var errorDescription: String? {
        switch self {
        case .duplicateArgument:
            return "Workflow Runtime launch-proof arguments were repeated."
        case .proofPathMissing:
            return "Workflow Runtime launch proof needs an absolute output path."
        case .proofPathInvalid:
            return "Workflow Runtime launch proof did not match the workflow digest."
        case .proofParentInvalid:
            return "Workflow Runtime launch-proof parent is not a safe directory."
        case .proofAlreadyExists:
            return "Workflow Runtime launch proof will not replace an existing path."
        case .proofWriteFailed:
            return "Workflow Runtime launch proof could not be written durably."
        }
    }
}

struct LocalMaxxingRuntimeWorkflowLaunchEvidence: Codable, Equatable, Sendable {
    let schemaVersion: Int
    let kind: String
    let outcome: String
    let workflowSHA256: String
    let workflowID: String
    let version: String
    let grantStatus: String
    let runID: String
    let runStatus: String
    let stateDirectorySHA256: String
    let nativeRuntime: Bool
    let workflowWindowCount: Int
    let generatedChildCount: Int
    let hostPID: Int32
    let readyAt: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case kind
        case outcome
        case workflowSHA256 = "workflow_sha256"
        case workflowID = "workflow_id"
        case version
        case grantStatus = "grant_status"
        case runID = "run_id"
        case runStatus = "run_status"
        case stateDirectorySHA256 = "state_directory_sha256"
        case nativeRuntime = "native_runtime"
        case workflowWindowCount = "workflow_window_count"
        case generatedChildCount = "generated_child_count"
        case hostPID = "host_pid"
        case readyAt = "ready_at"
    }
}

final class LocalMaxxingRuntimeWorkflowLaunchProbe: Sendable {
    static let proofArgument = "--localmaxxing-workflow-launch-proof"
    static let closeAfterReadyArgument =
        "--localmaxxing-workflow-close-after-ready"

    let requestedProofPath: String
    let closeAfterReady: Bool

    init(arguments: [String]) throws {
        let proofIndices = arguments.indices.filter {
            arguments[$0] == Self.proofArgument
        }
        let closeCount = arguments.filter {
            $0 == Self.closeAfterReadyArgument
        }.count
        guard proofIndices.count <= 1, closeCount <= 1 else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.duplicateArgument
        }
        guard let proofIndex = proofIndices.first,
              arguments.indices.contains(proofIndex + 1) else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofPathMissing
        }
        let selected = arguments[proofIndex + 1]
        guard selected.hasPrefix("/"), !selected.contains("\0") else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofPathInvalid
        }
        requestedProofPath = selected
        closeAfterReady = closeCount == 1
    }

    static func configured(
        arguments: [String]
    ) throws -> LocalMaxxingRuntimeWorkflowLaunchProbe? {
        let hasProof = arguments.contains(proofArgument)
        let hasClose = arguments.contains(closeAfterReadyArgument)
        guard hasProof || hasClose else { return nil }
        guard hasProof else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofPathMissing
        }
        return try LocalMaxxingRuntimeWorkflowLaunchProbe(arguments: arguments)
    }

    static func documentArguments(_ arguments: [String]) -> [String] {
        var documents: [String] = []
        var index = 0
        while index < arguments.count {
            let argument = arguments[index]
            if argument == proofArgument {
                index += 2
                continue
            }
            if argument == closeAfterReadyArgument {
                index += 1
                continue
            }
            if URL(fileURLWithPath: argument).pathExtension.lowercased()
                == LocalMaxxingRuntimeIdentity.workflowDocumentExtension {
                documents.append(argument)
            }
            index += 1
        }
        return documents
    }

    func recordReady(
        activation: LocalMaxxingRuntimeWorkflowActivation,
        workflowWindowCount: Int,
        now: Date = Date(),
        processIdentifier: Int32 = ProcessInfo.processInfo.processIdentifier
    ) throws -> LocalMaxxingRuntimeWorkflowLaunchEvidence {
        let proofURL = try validatedProofURL(
            workflowSHA256: activation.workflowSHA256
        )
        let evidence = LocalMaxxingRuntimeWorkflowLaunchEvidence(
            schemaVersion: 1,
            kind: "native_workflow_runtime_launch_v1",
            outcome: "ready",
            workflowSHA256: activation.workflowSHA256,
            workflowID: activation.workflowID,
            version: activation.version,
            grantStatus: activation.grantStatus,
            runID: activation.run?.runID ?? "",
            runStatus: activation.run?.status ?? "",
            stateDirectorySHA256: Self.sha256(activation.stateDirectory),
            nativeRuntime: true,
            workflowWindowCount: workflowWindowCount,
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

    private func validatedProofURL(workflowSHA256: String) throws -> URL {
        guard LocalMaxxingRuntimeActivation.isSHA256(workflowSHA256) else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofPathInvalid
        }
        let selected = URL(fileURLWithPath: requestedProofPath).standardizedFileURL
        guard selected.path == requestedProofPath,
              selected.lastPathComponent == "\(workflowSHA256).json" else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofPathInvalid
        }
        let parent = selected.deletingLastPathComponent()
        let values: URLResourceValues
        do {
            values = try parent.resourceValues(forKeys: [
                .isAliasFileKey, .isDirectoryKey, .isSymbolicLinkKey,
            ])
        } catch {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofParentInvalid
        }
        guard values.isDirectory == true,
              values.isSymbolicLink != true,
              values.isAliasFile != true,
              LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(parent)
        else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofParentInvalid
        }
        guard !FileManager.default.fileExists(atPath: selected.path) else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofAlreadyExists
        }
        return selected
    }

    private static func sha256(_ value: String) -> String {
        SHA256.hash(data: Data(value.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }

    private static func timestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [
            .withInternetDateTime, .withFractionalSeconds,
        ]
        return formatter.string(from: date)
    }

    private static func writeExclusive(_ data: Data, to url: URL) throws {
        let descriptor = Darwin.open(
            url.path,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            S_IRUSR | S_IWUSR
        )
        guard descriptor >= 0 else {
            if errno == EEXIST {
                throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofAlreadyExists
            }
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofWriteFailed
        }
        var succeeded = false
        defer {
            Darwin.close(descriptor)
            if !succeeded { Darwin.unlink(url.path) }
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
                if count <= 0 { return false }
                offset += count
            }
            return true
        }
        guard wroteAll, Darwin.fsync(descriptor) == 0 else {
            throw LocalMaxxingRuntimeWorkflowLaunchProbeError.proofWriteFailed
        }
        succeeded = true
    }
}
