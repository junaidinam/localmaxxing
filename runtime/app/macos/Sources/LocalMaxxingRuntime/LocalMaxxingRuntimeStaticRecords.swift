import AppKit
import CryptoKit
import Darwin
import Foundation
import WebKit


enum LocalMaxxingRuntimeRecordsError: String, Error, LocalizedError {
    case unavailable = "records_runtime_unavailable"
    case signature = "records_signature_invalid"
    case denied = "records_publisher_not_adopted"
    case invalid = "records_frame_invalid"
    case timeout = "records_session_timeout"
    case closed = "records_session_closed"
    var errorDescription: String? { rawValue }
}

struct LocalMaxxingRuntimeRecordsServiceError: Error, LocalizedError {
    let code: String
    init(_ value: String) {
        code = value.range(of: "^records_[a-z_]{1,100}$", options: .regularExpression) == nil
            ? "records_session_unavailable" : value
    }
    var errorDescription: String? {
        switch code {
        case "records_corrupt": "The application's saved records could not be verified. Existing data has been preserved."
        case "records_schema_downgrade", "records_session_schema_changed": "Open the updated application version to use its saved records."
        case "records_migration_history_changed", "records_migration_collision": "The application update could not migrate its records. Existing data has been preserved."
        case "records_writer_busy": "Another window is updating these records. Try opening the application again."
        default: "The application's records are unavailable (\(code))."
        }
    }
}

final class LocalMaxxingRuntimeRecordsSession: @unchecked Sendable {
    private let process: Process
    private let input: FileHandle
    private let output: FileHandle
    private let lock = NSLock()
    private var buffer = Data()
    private var closed = false
    private static let maxFrame = 1_100_000

    @MainActor
    init(activation: LocalMaxxingRuntimeActivation, usePlanSHA256: String? = nil, noninteractive: Bool = false) throws {
        guard let candidate = activation.staticRecords, candidate.signatureIsValid,
              let key = Data(base64Encoded: candidate.publisherPublicKeyBase64) else { throw LocalMaxxingRuntimeRecordsError.signature }
        guard Bundle.main.object(forInfoDictionaryKey: "LMXStaticRecordsVersion") as? Int == 1,
              let currentVersion = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String,
              currentVersion.compare(candidate.minimumRuntimeVersion, options: .numeric) != .orderedAscending,
              let executable = LocalMaxxingRuntimeActivationClient.bundledRuntimeExecutableURL() else { throw LocalMaxxingRuntimeRecordsError.unavailable }
        if !(try LocalMaxxingRuntimePublisherAdoption.isAdopted(identity: candidate.publisherIdentitySHA256, publicKey: key)) {
            guard !noninteractive else { throw LocalMaxxingRuntimeRecordsError.denied }
            let alert = NSAlert()
            alert.messageText = "Trust this application publisher?"
            alert.informativeText = "This offline application can store its own records on this Mac. Trust publisher \(candidate.publisherIdentitySHA256.prefix(12))…?"
            alert.addButton(withTitle: "Trust and Open")
            alert.addButton(withTitle: "Cancel")
            guard alert.runModal() == .alertFirstButtonReturn else { throw LocalMaxxingRuntimeRecordsError.denied }
            try LocalMaxxingRuntimePublisherAdoption.adopt(identity: candidate.publisherIdentitySHA256, publicKey: key)
        }
        var root = try LocalMaxxingRuntimeStorage.directory("data/runtime/static-records")
        if let usePlanSHA256 {
            guard LocalMaxxingRuntimeActivation.isSHA256(usePlanSHA256) else { throw LocalMaxxingRuntimeRecordsError.invalid }
            root = root.appendingPathComponent("Qualification/\(usePlanSHA256)", isDirectory: true)
        }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let child = Process()
        child.executableURL = executable
        child.arguments = ["app-static-records-session", activation.canonicalArtifactPath,
                           "--cache-root", activation.cacheURL.deletingLastPathComponent().path, "--data-root", root.path]
        child.environment = LocalMaxxingRuntimeActivationClient.safeEnvironment(ProcessInfo.processInfo.environment)
        let stdinPipe = Pipe(), stdoutPipe = Pipe()
        child.standardInput = stdinPipe
        child.standardOutput = stdoutPipe
        child.standardError = FileHandle.nullDevice
        try child.run()
        process = child
        input = stdinPipe.fileHandleForWriting
        output = stdoutPipe.fileHandleForReading
        // A crashed core must become a closed-session error, never terminate the app.
        _ = fcntl(input.fileDescriptor, F_SETNOSIGPIPE, 1)
        for fd in [input.fileDescriptor, output.fileDescriptor] {
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
        }
        do {
            let ready = try exchange(["type": "admit", "artifact_sha256": activation.artifactSHA256,
                "app_id": activation.appID, "publisher_identity_sha256": candidate.publisherIdentitySHA256,
                "signing_request_sha256": candidate.signingRequestSHA256])
            if ready["ok"] as? Bool == false, let code = ready["error"] as? String {
                throw LocalMaxxingRuntimeRecordsServiceError(code)
            }
            guard ready["type"] as? String == "ready", ready["artifact_sha256"] as? String == activation.artifactSHA256 else {
                throw LocalMaxxingRuntimeRecordsError.invalid
            }
        } catch {
            close()
            throw error
        }
    }

    func invoke(_ request: Data) async throws -> Data {
        try await Task.detached(priority: .userInitiated) { [self] in
            guard let object = try JSONSerialization.jsonObject(with: request) as? [String: Any] else { throw LocalMaxxingRuntimeRecordsError.invalid }
            return try JSONSerialization.data(withJSONObject: exchange(object), options: [.sortedKeys])
        }.value
    }

    func readUseStorage() throws -> [String: Any] {
        let response = try exchange(["op": "snapshot"])
        guard response["ok"] as? Bool == true, let value = response["value"] as? [String: Any],
              let collections = value["collections"] as? [String: Any] else { throw LocalMaxxingRuntimeRecordsError.invalid }
        return collections
    }

    func readUseRecordSnapshot() throws -> [String: Any] {
        let response = try exchange(["op": "snapshot"])
        guard response["ok"] as? Bool == true,
              let value = response["value"] as? [String: Any],
              let schema = value["schema_version"] as? Int,
              let revision = value["revision"] as? Int,
              let collections = value["collections"] as? [String: Any] else {
            throw LocalMaxxingRuntimeRecordsError.invalid
        }
        return ["schema_version": schema, "revision": revision, "collections": collections]
    }

    func installUseInitialData(_ data: [String: Any]) throws {
        let before = try exchange(["op": "snapshot"])
        guard let value = before["value"] as? [String: Any], let revision = value["revision"] as? Int,
              let collections = value["collections"] as? [String: Any], collections.isEmpty else { throw LocalMaxxingRuntimeRecordsError.invalid }
        var operations: [[String: Any]] = []
        for (collection, raw) in data {
            guard let records = raw as? [String: [String: Any]] else { throw LocalMaxxingRuntimeRecordsError.invalid }
            for (key, record) in records { operations.append(["op": "put", "collection": collection, "key": key, "value": record]) }
        }
        if operations.isEmpty { return }
        let reply = try exchange(["op": "transaction", "request_id": UUID().uuidString, "expected_revision": revision, "operations": operations])
        guard reply["ok"] as? Bool == true else { throw LocalMaxxingRuntimeRecordsError.invalid }
    }

    private func exchange(_ request: [String: Any]) throws -> [String: Any] {
        lock.lock()
        defer { lock.unlock() }
        guard !closed, process.isRunning else { throw LocalMaxxingRuntimeRecordsError.closed }
        var succeeded = false
        defer { if !succeeded { stopLocked() } }
        var frame = try JSONSerialization.data(withJSONObject: request, options: [.sortedKeys])
        guard frame.count <= 131_072 else { throw LocalMaxxingRuntimeRecordsError.invalid }
        frame.append(10)
        let deadline = ProcessInfo.processInfo.systemUptime + 10
        try frame.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                try wait(input.fileDescriptor, events: Int16(POLLOUT), until: deadline)
                let count = Darwin.write(input.fileDescriptor, bytes.baseAddress!.advanced(by: offset), bytes.count - offset)
                if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
                guard count > 0 else { throw LocalMaxxingRuntimeRecordsError.closed }
                offset += count
            }
        }
        while true {
            if let end = buffer.firstIndex(of: 10) {
                let line = buffer.prefix(upTo: end)
                guard line.count <= Self.maxFrame else { throw LocalMaxxingRuntimeRecordsError.invalid }
                let value = try JSONSerialization.jsonObject(with: Data(line))
                buffer.removeSubrange(...end)
                guard let response = value as? [String: Any] else { throw LocalMaxxingRuntimeRecordsError.invalid }
                succeeded = true
                return response
            }
            guard buffer.count <= Self.maxFrame else { throw LocalMaxxingRuntimeRecordsError.invalid }
            try wait(output.fileDescriptor, events: Int16(POLLIN), until: deadline)
            var bytes = [UInt8](repeating: 0, count: 16_384)
            let count = Darwin.read(output.fileDescriptor, &bytes, bytes.count)
            if count < 0 && (errno == EAGAIN || errno == EINTR) { continue }
            guard count > 0 else { throw LocalMaxxingRuntimeRecordsError.closed }
            buffer.append(contentsOf: bytes.prefix(count))
        }
    }

    private func wait(_ fd: Int32, events: Int16, until deadline: TimeInterval) throws {
        let remaining = deadline - ProcessInfo.processInfo.systemUptime
        guard remaining > 0 else { throw LocalMaxxingRuntimeRecordsError.timeout }
        var descriptor = pollfd(fd: fd, events: events, revents: 0)
        let result = Darwin.poll(&descriptor, 1, Int32(min(remaining * 1000, 10_000)))
        guard result > 0 else { throw LocalMaxxingRuntimeRecordsError.timeout }
        guard descriptor.revents & events != 0 else { throw LocalMaxxingRuntimeRecordsError.closed }
    }

    func close() {
        lock.lock()
        defer { lock.unlock() }
        stopLocked()
    }
    private func stopLocked() {
        guard !closed else { return }
        closed = true
        try? input.close()
        try? output.close()
        if process.isRunning { process.terminate() }
        let child = process
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) {
            if child.isRunning { _ = Darwin.kill(child.processIdentifier, SIGKILL) }
        }
    }
    deinit { close() }
}

@MainActor
final class LocalMaxxingRuntimeRecordsBridge: NSObject, WKScriptMessageHandlerWithReply {
    private let namespace: String
    private let artifactSHA256: String
    let session: LocalMaxxingRuntimeRecordsSession
    private var closed = false
    private(set) var activeRequestCount = 0
    init(namespace: String, session: LocalMaxxingRuntimeRecordsSession, artifactSHA256: String = "") {
        self.namespace = namespace; self.session = session; self.artifactSHA256 = artifactSHA256
    }
    func install(on configuration: WKWebViewConfiguration) {
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "lmxRecords")
    }
    func close(configuration: WKWebViewConfiguration?) {
        closed = true
        configuration?.userContentController.removeScriptMessageHandler(forName: "lmxRecords", contentWorld: .page)
        session.close()
    }
    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard !closed, activeRequestCount < 8, message.name == "lmxRecords", message.frameInfo.isMainFrame,
              message.frameInfo.securityOrigin.protocol == "app-resource", message.frameInfo.securityOrigin.host == namespace,
              let object = message.body as? [String: Any], JSONSerialization.isValidJSONObject(object),
              let request = try? JSONSerialization.data(withJSONObject: object), request.count <= 131_072 else {
            return (nil, "records_frame_invalid")
        }
        activeRequestCount += 1
        defer { activeRequestCount -= 1 }
        do {
            let response = try await session.invoke(request)
            guard !closed else { return (nil, "records_session_closed") }
            let decoded = try JSONSerialization.jsonObject(with: response)
            if let result = decoded as? [String: Any], result["ok"] as? Bool == true {
                if object["op"] as? String == "snapshot",
                   let value = result["value"] as? [String: Any],
                   let collections = value["collections"],
                   let data = try? JSONSerialization.data(withJSONObject: collections, options: [.sortedKeys]),
                   let text = String(data: data, encoding: .utf8) {
                    LocalMaxxingRuntimeNativeObservations.record("records_snapshot", artifactSHA256: artifactSHA256, value: text)
                }
                for operation in object["operations"] as? [[String: Any]] ?? [] {
                    if let op = operation["op"] as? String, ["put", "delete"].contains(op) {
                        let key = (operation["collection"] as? String ?? "") + "/" + (operation["key"] as? String ?? "")
                        LocalMaxxingRuntimeNativeObservations.record("records_" + op, artifactSHA256: artifactSHA256, value: key)
                    }
                }
            }
            return (decoded, nil)
        } catch {
            return (nil, "records_session_unavailable")
        }
    }
}
