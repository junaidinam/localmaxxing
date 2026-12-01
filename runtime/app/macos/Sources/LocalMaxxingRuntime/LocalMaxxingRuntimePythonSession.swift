import AppKit
import CryptoKit
import Darwin
import Foundation
import Security

enum LocalMaxxingRuntimePythonError: String, Error, LocalizedError {
    case activationMissing = "python_handler_activation_missing"
    case signatureInvalid = "python_handler_signature_invalid"
    case adoptionDenied = "python_handler_publisher_not_adopted"
    case adoptionStoreFailed = "python_handler_adoption_store_failed"
    case qualificationGateInvalid = "python_qualification_gate_invalid"
    case releaseGateClosed = "python_handler_release_gate_closed"
    case sessionLaunchFailed = "python_handler_session_launch_failed"
    case sessionFrameInvalid = "python_handler_session_frame_invalid"
    case sessionTimedOut = "python_handler_session_timed_out"
    case sessionClosed = "python_handler_session_closed"

    var errorDescription: String? { rawValue }
}

struct LocalMaxxingRuntimePythonHelperFailure: Error, Equatable, Sendable {
    let code: String

    init?(_ value: Any?) {
        guard let code = value as? String else {
            return nil
        }
        let internalCode = code.range(
            of: #"^(native_python|python|workflow)_[a-z0-9_]{1,111}$"#,
            options: .regularExpression
        ) != nil
        // Preserve the one closed protocol code emitted for an exception in
        // admitted application source. Do not accept arbitrary LMXAPP text:
        // only this literal is safe to expose as routing evidence.
        let applicationCode = code == "LMXAPP-E-HANDLER-APPLICATION"
        guard internalCode || applicationCode else { return nil }
        self.code = code
    }
}

struct LocalMaxxingRuntimePythonAdmission: Encodable, Equatable, Sendable {
    let schemaVersion: Int
    let verifierID: String
    let parentPID: Int32
    let sessionID: String
    let artifactSHA256: String
    let cacheManifestSHA256: String
    let publisherIdentitySHA256: String
    let signingRequestSHA256: String
    let capabilityManifestSHA256: String
    let signatureDecision: String
    let adoptionDecision: String
    let releaseDecision: String
    let qualificationMode: Bool
    let admissionDigest: String

    enum CodingKeys: String, CodingKey {
        case schemaVersion = "schema_version"
        case verifierID = "verifier_id"
        case parentPID = "parent_pid"
        case sessionID = "session_id"
        case artifactSHA256 = "artifact_sha256"
        case cacheManifestSHA256 = "cache_manifest_sha256"
        case publisherIdentitySHA256 = "publisher_identity_sha256"
        case signingRequestSHA256 = "signing_request_sha256"
        case capabilityManifestSHA256 = "capability_manifest_sha256"
        case signatureDecision = "signature_decision"
        case adoptionDecision = "adoption_decision"
        case releaseDecision = "release_decision"
        case qualificationMode = "qualification_mode"
        case admissionDigest = "admission_digest"
    }

    fileprivate var unsignedObject: [String: Any] {
        [
            "schema_version": schemaVersion,
            "verifier_id": verifierID,
            "parent_pid": parentPID,
            "session_id": sessionID,
            "artifact_sha256": artifactSHA256,
            "cache_manifest_sha256": cacheManifestSHA256,
            "publisher_identity_sha256": publisherIdentitySHA256,
            "signing_request_sha256": signingRequestSHA256,
            "capability_manifest_sha256": capabilityManifestSHA256,
            "signature_decision": signatureDecision,
            "adoption_decision": adoptionDecision,
            "release_decision": releaseDecision,
            "qualification_mode": qualificationMode,
        ]
    }
}

enum LocalMaxxingRuntimePublisherAdoption {
    static let service = "ai.localmaxxing.runtime.publisher-adoption-v1"

    static func isAdopted(identity: String, publicKey: Data) throws -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identity,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return false }
        guard status == errSecSuccess, let stored = item as? Data else {
            throw LocalMaxxingRuntimePythonError.adoptionStoreFailed
        }
        guard stored == publicKey else {
            throw LocalMaxxingRuntimePythonError.adoptionDenied
        }
        return true
    }

    static func adopt(identity: String, publicKey: Data) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: identity,
            kSecValueData as String: publicKey,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        if status == errSecDuplicateItem {
            guard try isAdopted(identity: identity, publicKey: publicKey) else {
                throw LocalMaxxingRuntimePythonError.adoptionDenied
            }
            return
        }
        guard status == errSecSuccess else {
            throw LocalMaxxingRuntimePythonError.adoptionStoreFailed
        }
    }
}

@MainActor
enum LocalMaxxingRuntimePythonAdmissionVerifier {
    static func verify(
        activation: LocalMaxxingRuntimeActivation,
        qualificationMode: Bool,
        allowAdoptionPrompt: Bool = true
    ) throws -> LocalMaxxingRuntimePythonAdmission {
        guard let candidate = activation.pythonHandler else {
            throw LocalMaxxingRuntimePythonError.activationMissing
        }
        guard signatureIsValid(candidate),
              let publicKeyData = Data(
                base64Encoded: candidate.publisherPublicKeyBase64
              ) else {
            throw LocalMaxxingRuntimePythonError.signatureInvalid
        }
        let gate = try releaseGate()
        if qualificationMode {
            guard gate.status == "no-go", gate.execution == "disabled" else {
                throw LocalMaxxingRuntimePythonError.qualificationGateInvalid
            }
        } else {
            guard ["go", "developer"].contains(gate.status), gate.execution == "enabled",
                  gate.capabilityManifestSHA256 == candidate.pythonCapabilityManifestSHA256 else {
                throw LocalMaxxingRuntimePythonError.releaseGateClosed
            }
        }
        if gate.status != "developer", !(try LocalMaxxingRuntimePublisherAdoption.isAdopted(
            identity: candidate.publisherIdentitySHA256,
            publicKey: publicKeyData
        )) {
            if qualificationMode {
                try LocalMaxxingRuntimePublisherAdoption.adopt(
                    identity: candidate.publisherIdentitySHA256,
                    publicKey: publicKeyData
                )
            } else {
                guard allowAdoptionPrompt else {
                    throw LocalMaxxingRuntimePythonError.adoptionDenied
                }
                let alert = NSAlert()
                alert.messageText = "Trust this application publisher?"
                alert.informativeText =
                    "Python-backed applications can use only the Runtime capabilities shown by LocalMaxxing. Trust publisher \(candidate.publisherIdentitySHA256.prefix(12))… on this Mac?"
                alert.addButton(withTitle: "Trust and Open")
                alert.addButton(withTitle: "Cancel")
                guard alert.runModal() == .alertFirstButtonReturn else {
                    throw LocalMaxxingRuntimePythonError.adoptionDenied
                }
                try LocalMaxxingRuntimePublisherAdoption.adopt(
                    identity: candidate.publisherIdentitySHA256,
                    publicKey: publicKeyData
                )
            }
        }
        let unsigned: [String: Any] = [
            "schema_version": 1,
            "verifier_id": "localmaxxing-runtime-native-python-v1",
            "parent_pid": ProcessInfo.processInfo.processIdentifier,
            "session_id": "python-session-\(UUID().uuidString.lowercased())",
            "artifact_sha256": activation.artifactSHA256,
            "cache_manifest_sha256": activation.cacheManifestSHA256,
            "publisher_identity_sha256": candidate.publisherIdentitySHA256,
            "signing_request_sha256": candidate.signingRequestSHA256,
            "capability_manifest_sha256": candidate.pythonCapabilityManifestSHA256,
            "signature_decision": "verified",
            "adoption_decision": "adopted",
            "release_decision": qualificationMode ? "qualified-proof" : gate.status,
            "qualification_mode": qualificationMode,
        ]
        let canonical = try canonicalJSON(unsigned)
        let digest = SHA256.hash(
            data: Data("localmaxxing.native-python-admission.v1\0".utf8)
                + canonical
        ).hex
        return LocalMaxxingRuntimePythonAdmission(
            schemaVersion: 1,
            verifierID: unsigned["verifier_id"] as! String,
            parentPID: ProcessInfo.processInfo.processIdentifier,
            sessionID: unsigned["session_id"] as! String,
            artifactSHA256: activation.artifactSHA256,
            cacheManifestSHA256: activation.cacheManifestSHA256,
            publisherIdentitySHA256: candidate.publisherIdentitySHA256,
            signingRequestSHA256: candidate.signingRequestSHA256,
            capabilityManifestSHA256: candidate.pythonCapabilityManifestSHA256,
            signatureDecision: "verified",
            adoptionDecision: "adopted",
            releaseDecision: qualificationMode ? "qualified-proof" : gate.status,
            qualificationMode: qualificationMode,
            admissionDigest: digest
        )
    }

    nonisolated static func signatureIsValid(
        _ candidate: LocalMaxxingRuntimePythonHandlerActivation
    ) -> Bool {
        guard
            let request = Data(base64Encoded: candidate.signingRequestCanonicalBase64),
            let publicKeyData = Data(base64Encoded: candidate.publisherPublicKeyBase64),
            let signature = Data(base64Encoded: candidate.signatureBase64),
            publicKeyData.count == 32,
            signature.count == 64,
            SHA256.hash(data: request).hex == candidate.signingRequestSHA256,
            SHA256.hash(data: publicKeyData).hex == candidate.publisherIdentitySHA256,
            let publicKey = try? Curve25519.Signing.PublicKey(
                rawRepresentation: publicKeyData
            )
        else { return false }
        return publicKey.isValidSignature(signature, for: request)
    }

    private static func releaseGate() throws -> (
        status: String,
        execution: String,
        capabilityManifestSHA256: String?
    ) {
        guard let url = Bundle.main.resourceURL?.appendingPathComponent(
            "python/python-wasi-execution-gate-v1.json"
        ), let data = try? Data(contentsOf: url),
              let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              value["schema_version"] as? Int == 1,
              let status = value["status"] as? String,
              let execution = value["v2_python_execution"] as? String else {
            throw LocalMaxxingRuntimePythonError.releaseGateClosed
        }
        if status == "no-go" && execution == "disabled" {
            return (status, execution, nil)
        }
        if status == "developer" {
            let helper = "Contents/Helpers/LocalMaxxingRuntimeWasiPythonService.app/Contents/"
            let paths: Set<String> = [
                "Contents/Resources/localmaxxing-runtime-core/localmaxxing-runtime",
                helper + "MacOS/LocalMaxxingRuntimeWasiPythonService",
                helper + "Resources/python/cpython-3.13.15-wasip1.wasm",
                helper + "Resources/python/python-wasi-capabilities-v1.json",
                helper + "Resources/python/python-wasi-host-abi-v1.json",
            ]
            guard execution == "enabled", value["public_release"] as? Bool == false,
                  value["helper_composed"] as? Bool == true,
                  Set(value.keys) == Set(["schema_version", "status", "v2_python_execution",
                    "helper_composed", "public_release", "resources", "capability_manifest_sha256"]),
                  let resources = value["resources"] as? [String: String], Set(resources.keys) == paths,
                  let capability = value["capability_manifest_sha256"] as? String,
                  capability == resources[helper + "Resources/python/python-wasi-capabilities-v1.json"] else {
                throw LocalMaxxingRuntimePythonError.releaseGateClosed
            }
            for (path, expected) in resources {
                let resource = Bundle.main.bundleURL.appendingPathComponent(path)
                guard resource.standardizedFileURL.path == resource.resolvingSymlinksInPath().path,
                      let bytes = try? Data(contentsOf: resource), SHA256.hash(data: bytes).hex == expected else {
                    throw LocalMaxxingRuntimePythonError.releaseGateClosed
                }
            }
            return (status, execution, capability)
        }
        let expectedKeys: Set<String> = [
            "schema_version", "status", "v2_python_execution",
            "helper_composed", "blockers", "activation_receipt",
            "activation_receipt_sha256", "capability_manifest_sha256",
            "qualified_runtime_bundle_sha256",
        ]
        guard status == "go", execution == "enabled",
              Set(value.keys) == expectedKeys,
              value["helper_composed"] as? Bool == true,
              let blockers = value["blockers"] as? [Any], blockers.isEmpty,
              let receiptName = value["activation_receipt"] as? String,
              receiptName == "lmxapp-software-three-heldout-proof.receipt.json",
              let receiptSHA256 = value["activation_receipt_sha256"] as? String,
              let capabilitySHA256 = value["capability_manifest_sha256"] as? String,
              let qualifiedRuntimeSHA256 = value[
                "qualified_runtime_bundle_sha256"
              ] as? String,
              let runtimeExecutable = Bundle.main.executableURL,
              let runtimeExecutableData = try? Data(contentsOf: runtimeExecutable),
              signatureIndependentExecutableSHA256(runtimeExecutableData)
                == qualifiedRuntimeSHA256,
              let receiptURL = Bundle.main.resourceURL?.appendingPathComponent(
                "python/\(receiptName)"
              ), let receiptData = try? Data(contentsOf: receiptURL),
              SHA256.hash(data: receiptData).hex == receiptSHA256,
              let receipt = try? JSONSerialization.jsonObject(
                with: receiptData
              ) as? [String: Any],
              receipt["schema_version"] as? Int == 1,
              receipt["kind"] as? String == "localmaxxing_v2_three_heldout_qualification",
              receipt["cohort_id"] as? String == "lmxapp-software-heldout-v2",
              receipt["native_qualification_status"] as? String == "go",
              receipt["relay_qualification_status"] as? String == "go",
              receipt["normal_entry_qualification_status"] as? String == "go",
              receipt["restart_qualification_status"] as? String == "go",
              receipt["dependency_fallback_qualification_status"] as? String == "go",
              receipt["activation_status"] as? String == "go",
              let qualificationBlockers = receipt["qualification_blockers"]
                as? [Any], qualificationBlockers.isEmpty,
              receipt["passed_case_count"] as? Int == 3,
              receipt["capability_manifest_sha256"] as? String == capabilitySHA256,
              let cases = receipt["cases"] as? [[String: Any]], cases.count == 3,
              cases.allSatisfy({ item in
                guard
                    item["passed"] as? Bool == true,
                    (item["native"] as? [String: Any])?["outcome"]
                        as? String == "passed",
                    (item["repair"] as? [String: Any])?[
                        "frontier_relay_qualified"
                    ] as? Bool == true,
                    let normalEntry = item["normal_entry"]
                        as? [String: Any],
                    normalEntry["outcome"] as? String == "passed",
                    normalEntry["endpoint"] as? String
                        == "api/projects/create",
                    normalEntry["application_session_started"] as? Bool
                        == true,
                    normalEntry["first_controller_action"] as? String
                        == "implement",
                    let restart = item["restart_proof"] as? [String: Any],
                    restart["outcome"] as? String == "passed",
                    restart["zero_duplicate_effects"] as? Bool == true,
                    let boundaries = restart["boundaries"] as? [String]
                else { return false }
                return Set(boundaries) == Set([
                    "task_lease", "relay_challenge", "candidate_patch",
                    "package_publication", "first_runtime_use",
                    "before_reopen",
                ]) && boundaries.count == 6
              }),
              cases.contains(where: { item in
                guard let fallback = item["dependency_fallback"]
                    as? [String: Any]
                else { return false }
                return fallback["outcome"] as? String == "passed"
                    && fallback["attempted_external_dependency"] as? Bool
                        == true
                    && fallback["dependency_rejected"] as? Bool == true
                    && fallback["selected_strategy"] as? String
                        == "dependency_free"
                    && fallback["no_second_start"] as? Bool == true
              })
        else {
            throw LocalMaxxingRuntimePythonError.releaseGateClosed
        }
        return (status, execution, capabilitySHA256)
    }

    nonisolated static func signatureIndependentExecutableSHA256(
        _ data: Data
    ) -> String? {
        func wholeFileDigest() -> String {
            SHA256.hash(data: data).hex
        }
        guard data.count >= 32 else { return wholeFileDigest() }
        let magic = Array(data.prefix(4))
        let littleEndian: Bool
        if magic == [0xcf, 0xfa, 0xed, 0xfe] {
            littleEndian = true
        } else if magic == [0xfe, 0xed, 0xfa, 0xcf] {
            littleEndian = false
        } else {
            return wholeFileDigest()
        }
        func uint32(at offset: Int) -> UInt32? {
            guard offset >= 0, offset + 4 <= data.count else { return nil }
            let bytes = [
                UInt32(data[offset]), UInt32(data[offset + 1]),
                UInt32(data[offset + 2]), UInt32(data[offset + 3]),
            ]
            if littleEndian {
                return bytes[0] | (bytes[1] << 8) | (bytes[2] << 16)
                    | (bytes[3] << 24)
            }
            return (bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8)
                | bytes[3]
        }
        guard let commandCountValue = uint32(at: 16),
              let commandBytesValue = uint32(at: 20) else { return nil }
        let commandCount = Int(commandCountValue)
        let commandsEnd = 32 + Int(commandBytesValue)
        guard commandCount <= 4096, commandsEnd <= data.count else { return nil }
        var commandOffset = 32
        var signature: (
            commandFieldOffset: Int, payloadOffset: Int, payloadSize: Int
        )?
        var normalizedRanges: [(offset: Int, size: Int)] = []
        for _ in 0..<commandCount {
            guard commandOffset + 8 <= commandsEnd,
                  let command = uint32(at: commandOffset),
                  let commandSizeValue = uint32(at: commandOffset + 4) else {
                return nil
            }
            let commandSize = Int(commandSizeValue)
            guard commandSize >= 8,
                  commandOffset + commandSize <= commandsEnd else { return nil }
            if command == 0x1d {
                guard signature == nil, commandSize >= 16,
                      let payloadOffsetValue = uint32(at: commandOffset + 8),
                      let payloadSizeValue = uint32(at: commandOffset + 12) else {
                    return nil
                }
                let payloadOffset = Int(payloadOffsetValue)
                let payloadSize = Int(payloadSizeValue)
                guard payloadSize > 0, payloadOffset >= commandsEnd,
                      payloadOffset <= data.count - payloadSize else { return nil }
                signature = (commandOffset + 8, payloadOffset, payloadSize)
            } else if command == 0x19, commandSize >= 72,
                      Array(data[(commandOffset + 8)..<(commandOffset + 18)])
                        == Array("__LINKEDIT".utf8) {
                normalizedRanges.append((commandOffset + 32, 8))
                normalizedRanges.append((commandOffset + 48, 8))
            }
            commandOffset += commandSize
        }
        guard commandOffset == commandsEnd else { return nil }
        guard let signature else { return wholeFileDigest() }
        var executable = Data(data.prefix(signature.payloadOffset))
        executable.replaceSubrange(
            signature.commandFieldOffset..<(signature.commandFieldOffset + 8),
            with: repeatElement(UInt8(0), count: 8)
        )
        for range in normalizedRanges {
            executable.replaceSubrange(
                range.offset..<(range.offset + range.size),
                with: repeatElement(UInt8(0), count: range.size)
            )
        }
        executable.append(
            data.suffix(from: signature.payloadOffset + signature.payloadSize)
        )
        var normalized = Data("localmaxxing-macho-code-v1".utf8)
        normalized.append(0)
        normalized.append(executable)
        return SHA256.hash(data: normalized).hex
    }

    private static func canonicalJSON(_ value: [String: Any]) throws -> Data {
        guard JSONSerialization.isValidJSONObject(value) else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return try JSONSerialization.data(
            withJSONObject: value,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
    }
}

final class LocalMaxxingRuntimePythonSession: @unchecked Sendable {
    static let maximumFrameBytes = 65_536
    private let process: Process
    private let input: FileHandle
    private let output: FileHandle
    private let admission: LocalMaxxingRuntimePythonAdmission
    private let fileGrantRoot: URL
    private let lock = NSLock()
    private var readBuffer = Data()
    private var isClosed = false
    private(set) var helperPID: Int32 = 0

    var sessionID: String { admission.sessionID }
    var processIdentifier: Int32 { process.processIdentifier }

    var isManagedHelperRunning: Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning, helperPID > 1 else { return false }
        return Darwin.kill(helperPID, 0) == 0 || errno == EPERM
    }

    @MainActor
    init(
        activation: LocalMaxxingRuntimeActivation,
        admission: LocalMaxxingRuntimePythonAdmission,
        usePlanSHA256: String? = nil
    ) throws {
        guard let executable = LocalMaxxingRuntimeActivationClient
            .bundledRuntimeExecutableURL() else {
            throw LocalMaxxingRuntimePythonError.sessionLaunchFailed
        }
        let dataRoot = try Self.dataRoot(
            qualificationMode: admission.qualificationMode,
            artifactSHA256: admission.artifactSHA256,
            usePlanSHA256: usePlanSHA256
        )
        let storageRoot = try LocalMaxxingRuntimeStorage.root()
        let fileGrantRoot = try LocalMaxxingRuntimeStorage.directory("runs/localmaxxing/runtime/file-grants")
            .appendingPathComponent(admission.sessionID, isDirectory: true)
        try FileManager.default.createDirectory(
            at: fileGrantRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let child = Process()
        child.executableURL = executable
        child.arguments = [
            "app-python-session",
            activation.canonicalArtifactPath,
            "--cache-root", activation.cacheURL.deletingLastPathComponent().path,
            "--data-root", dataRoot.path,
            "--storage-root", storageRoot.path,
            "--runtime-bundle", Bundle.main.bundleURL.path,
        ]
        child.environment = LocalMaxxingRuntimeActivationClient.safeEnvironment(
            ProcessInfo.processInfo.environment
        )
        let stdinPipe = Pipe()
        let stdoutPipe = Pipe()
        child.standardInput = stdinPipe
        child.standardOutput = stdoutPipe
        child.standardError = FileHandle.nullDevice
        do {
            try child.run()
        } catch {
            throw LocalMaxxingRuntimePythonError.sessionLaunchFailed
        }
        self.process = child
        self.input = stdinPipe.fileHandleForWriting
        self.output = stdoutPipe.fileHandleForReading
        self.admission = admission
        self.fileGrantRoot = fileGrantRoot
        do {
            try Self.writeFrame(
                ["type": "admit", "admission": admission.dictionary],
                to: input
            )
            let ready = try Self.readFrame(
                from: output,
                process: child,
                buffer: &readBuffer,
                timeout: 25
            )
            if ready["type"] as? String == "error",
               let failure = LocalMaxxingRuntimePythonHelperFailure(
                ready["code"]
               ) {
                throw failure
            }
            guard ready["schema_version"] as? Int == 1,
                  ready["type"] as? String == "ready",
                  ready["session_id"] as? String == admission.sessionID,
                  ready["artifact_sha256"] as? String == activation.artifactSHA256,
                  let helper = ready["helper_pid"] as? Int,
                  helper > 1 else {
                throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
            }
            helperPID = Int32(helper)
        } catch {
            child.terminate()
            throw error
        }
    }

    func invoke(requestID: String, method: String, params: [String: Any]) async throws -> Any {
        guard JSONSerialization.isValidJSONObject(params) else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let paramsData = try JSONSerialization.data(withJSONObject: params)
        let resultData = try await Task.detached(priority: .userInitiated) { [self] in
            try invokeBlocking(
                requestID: requestID,
                method: method,
                paramsData: paramsData
            )
        }.value
        guard let envelope = try JSONSerialization.jsonObject(with: resultData)
            as? [String: Any], let result = envelope["result"] else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return result
    }

    private func invokeBlocking(
        requestID: String,
        method: String,
        paramsData: Data
    ) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning else {
            throw LocalMaxxingRuntimePythonError.sessionClosed
        }
        guard let params = try JSONSerialization.jsonObject(with: paramsData)
            as? [String: Any] else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        try Self.writeFrame(
            [
                "schema_version": 1,
                "type": "invoke",
                "session_id": admission.sessionID,
                "request_id": requestID,
                "method": method,
                "params": params,
            ],
            to: input
        )
        let reply = try Self.readFrame(
            from: output,
            process: process,
            buffer: &readBuffer,
            timeout: 25
        )
        if reply["type"] as? String == "error",
           let failure = LocalMaxxingRuntimePythonHelperFailure(reply["code"]) {
            throw failure
        }
        guard reply["schema_version"] as? Int == 1,
              reply["type"] as? String == "result",
              reply["session_id"] as? String == admission.sessionID,
              reply["request_id"] as? String == requestID,
              let result = reply["result"] else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return try JSONSerialization.data(withJSONObject: ["result": result])
    }

    func installUseInitialData(_ initialData: [String: Any]) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning else {
            throw LocalMaxxingRuntimePythonError.sessionClosed
        }
        let encoded = try LocalMaxxingRuntimeUsePlan.canonicalJSON(initialData)
        guard encoded.utf8.count <= 48 * 1024 else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        try Self.writeFrame(
            [
                "schema_version": 1,
                "type": "install_use_initial_data",
                "session_id": admission.sessionID,
                "initial_data": initialData,
            ],
            to: input
        )
        let reply = try Self.readFrame(
            from: output,
            process: process,
            buffer: &readBuffer,
            timeout: 10
        )
        if reply["type"] as? String == "error",
           let failure = LocalMaxxingRuntimePythonHelperFailure(reply["code"]) {
            throw failure
        }
        guard reply["schema_version"] as? Int == 1,
              reply["type"] as? String == "use_initial_data_installed",
              reply["session_id"] as? String == admission.sessionID else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
    }

    func readWorkflowTrace(_ specs: [[String: String]]) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning else { throw LocalMaxxingRuntimePythonError.sessionClosed }
        try Self.writeFrame(["schema_version": 1, "type": "read_workflow_trace",
            "session_id": admission.sessionID, "specs": specs], to: input)
        let reply = try Self.readFrame(from: output, process: process, buffer: &readBuffer, timeout: 10)
        if reply["type"] as? String == "error", let failure = LocalMaxxingRuntimePythonHelperFailure(reply["code"]) { throw failure }
        guard reply["type"] as? String == "workflow_trace", reply["session_id"] as? String == admission.sessionID,
              let trace = reply["trace"] as? [String: Any] else { throw LocalMaxxingRuntimePythonError.sessionFrameInvalid }
        return try LocalMaxxingRuntimeUsePlan.canonicalJSON(trace)
    }

    func readUseStorage() throws -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning else {
            throw LocalMaxxingRuntimePythonError.sessionClosed
        }
        try Self.writeFrame(
            [
                "schema_version": 1,
                "type": "read_use_storage",
                "session_id": admission.sessionID,
            ],
            to: input
        )
        let reply = try Self.readFrame(
            from: output,
            process: process,
            buffer: &readBuffer,
            timeout: 10
        )
        if reply["type"] as? String == "error",
           let failure = LocalMaxxingRuntimePythonHelperFailure(reply["code"]) {
            throw failure
        }
        guard reply["schema_version"] as? Int == 1,
              reply["type"] as? String == "use_storage",
              reply["session_id"] as? String == admission.sessionID,
              let storage = reply["storage"] as? [String: Any],
              let encoded = try? LocalMaxxingRuntimeUsePlan.canonicalJSON(storage),
              encoded.utf8.count <= 48 * 1024 else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return storage
    }

    func installFileGrant(
        _ grant: LocalMaxxingRuntimePythonFileGrant,
        filename: String,
        data: Data
    ) async throws -> [String: Any] {
        let replyData = try await Task.detached(priority: .userInitiated) { [self] in
            try installFileGrantBlocking(
                grant,
                filename: filename,
                data: data
            )
        }.value
        guard let reply = try JSONSerialization.jsonObject(with: replyData)
            as? [String: Any] else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return reply
    }

    private func installFileGrantBlocking(
        _ grant: LocalMaxxingRuntimePythonFileGrant,
        filename: String,
        data: Data
    ) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, process.isRunning,
              grant.operation == "selected-file-read-v1",
              grant.grantID.range(
                of: #"^[A-Za-z][A-Za-z0-9._-]{0,127}$"#,
                options: .regularExpression
              ) != nil,
              !filename.isEmpty,
              filename == URL(fileURLWithPath: filename).lastPathComponent,
              data.count <= grant.maxSizeBytes else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let suffix = URL(fileURLWithPath: filename).pathExtension.lowercased()
        guard grant.extensions.contains("." + suffix) else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let staged = fileGrantRoot.appendingPathComponent(
            grant.grantID + ".grant",
            isDirectory: false
        )
        let storageRoot = try LocalMaxxingRuntimeStorage.root()
        guard staged.standardizedFileURL.path.hasPrefix(storageRoot.path + "/"),
              staged.standardizedFileURL == staged.resolvingSymlinksInPath() else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let reservation = try LocalMaxxingRuntimeStorageReservation(root: storageRoot, bytes: Int64(data.count))
        defer { reservation.close() }
        try reservation.check()
        try data.write(to: staged, options: [.atomic])
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o600], ofItemAtPath: staged.path
        )
        let sha256 = SHA256.hash(data: data).hex
        do {
            try Self.writeFrame(
                [
                    "schema_version": 1,
                    "type": "install_file_grant",
                    "session_id": admission.sessionID,
                    "grant_id": grant.grantID,
                    "filename": filename,
                    "staged_path": staged.path,
                    "size_bytes": data.count,
                    "sha256": sha256,
                ],
                to: input
            )
            let reply = try Self.readFrame(
                from: output,
                process: process,
                buffer: &readBuffer,
                timeout: 10
            )
            guard reply["schema_version"] as? Int == 1,
                  reply["type"] as? String == "file_grant_installed",
                  reply["session_id"] as? String == admission.sessionID,
                  reply["grant_id"] as? String == grant.grantID,
                  reply["size_bytes"] as? Int == data.count,
                  reply["sha256"] as? String == sha256 else {
                throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
            }
            return try JSONSerialization.data(withJSONObject: reply)
        } catch {
            try? FileManager.default.removeItem(at: staged)
            throw error
        }
    }

    func close() {
        lock.lock()
        guard !isClosed else { lock.unlock(); return }
        isClosed = true
        if process.isRunning {
            try? Self.writeFrame(
                [
                    "schema_version": 1,
                    "type": "shutdown",
                    "session_id": admission.sessionID,
                ],
                to: input
            )
        }
        try? input.close()
        lock.unlock()
        let deadline = Date().addingTimeInterval(4)
        while process.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning { process.terminate() }
        let terminateDeadline = Date().addingTimeInterval(2)
        while process.isRunning && Date() < terminateDeadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        if process.isRunning { Darwin.kill(process.processIdentifier, SIGKILL) }
        try? output.close()
        try? FileManager.default.removeItem(at: fileGrantRoot)
    }

    deinit { close() }

    private static func dataRoot(
        qualificationMode: Bool,
        artifactSHA256: String,
        usePlanSHA256: String?
    ) throws -> URL {
        let persistentRoot = try LocalMaxxingRuntimeStorage.directory("data/runtime/python-records")
        try FileManager.default.createDirectory(
            at: persistentRoot,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        if let usePlanSHA256 {
            guard usePlanSHA256.range(
                of: #"^[0-9a-f]{64}$"#,
                options: .regularExpression
            ) != nil else {
                throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
            }
            let root = persistentRoot
                .appendingPathComponent("UseQualification", isDirectory: true)
                .appendingPathComponent(artifactSHA256, isDirectory: true)
                .appendingPathComponent(usePlanSHA256, isDirectory: true)
            try FileManager.default.createDirectory(
                at: root,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            return root
        }
        guard qualificationMode else { return persistentRoot }
        let root = persistentRoot
            .appendingPathComponent("Qualification", isDirectory: true)
            .appendingPathComponent(artifactSHA256, isDirectory: true)
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return root
    }

    private static func writeFrame(
        _ value: [String: Any],
        to handle: FileHandle
    ) throws {
        guard JSONSerialization.isValidJSONObject(value) else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        var data = try JSONSerialization.data(
            withJSONObject: value,
            options: [.sortedKeys, .withoutEscapingSlashes]
        )
        data.append(0x0A)
        guard data.count <= maximumFrameBytes else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        try handle.write(contentsOf: data)
    }

    private static func readFrame(
        from handle: FileHandle,
        process: Process,
        buffer: inout Data,
        timeout: TimeInterval
    ) throws -> [String: Any] {
        let deadline = Date().addingTimeInterval(timeout)
        while true {
            if let newline = buffer.firstIndex(of: 0x0A) {
                let line = buffer.prefix(upTo: newline)
                buffer.removeSubrange(...newline)
                guard line.count <= maximumFrameBytes,
                      let value = try JSONSerialization.jsonObject(
                        with: Data(line), options: [.fragmentsAllowed]
                      ) as? [String: Any] else {
                    throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
                }
                return value
            }
            guard buffer.count <= maximumFrameBytes else {
                throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
            }
            if !process.isRunning {
                throw LocalMaxxingRuntimePythonError.sessionClosed
            }
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0 else {
                throw LocalMaxxingRuntimePythonError.sessionTimedOut
            }
            var descriptor = pollfd(
                fd: handle.fileDescriptor,
                events: Int16(POLLIN),
                revents: 0
            )
            let milliseconds = Int32(min(remaining * 1_000, 100))
            let status = Darwin.poll(&descriptor, 1, milliseconds)
            if status < 0 && errno != EINTR {
                throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
            }
            if status > 0 {
                var chunk = [UInt8](repeating: 0, count: 4_096)
                let count = Darwin.read(
                    handle.fileDescriptor,
                    &chunk,
                    chunk.count
                )
                if count > 0 {
                    buffer.append(contentsOf: chunk.prefix(count))
                } else if count == 0 {
                    throw LocalMaxxingRuntimePythonError.sessionClosed
                } else if errno != EINTR && errno != EAGAIN {
                    throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
                }
            }
        }
    }
}

private extension Digest {
    var hex: String { map { String(format: "%02x", $0) }.joined() }
}

private extension LocalMaxxingRuntimePythonAdmission {
    var dictionary: [String: Any] {
        var value = unsignedObject
        value["admission_digest"] = admissionDigest
        return value
    }
}
