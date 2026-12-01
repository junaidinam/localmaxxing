import AppKit
import CryptoKit
import Darwin
import Foundation

/// Native events go beside the controller's launch proof, outside app content.
/// Generated JavaScript cannot select the output path or claim an event.
@MainActor
enum LocalMaxxingRuntimeNativeObservations {
    static let session = UUID().uuidString
    static func record(_ action: String, artifactSHA256: String, value: String? = nil, metadata: [String: Any] = [:]) {
        let args = ProcessInfo.processInfo.arguments
        guard let index = args.firstIndex(of: LocalMaxxingRuntimeLaunchProbe.proofArgument),
              args.indices.contains(index + 1) else { return }
        let proof = URL(fileURLWithPath: args[index + 1]).standardizedFileURL
        let digest = proof.deletingPathExtension().lastPathComponent
        guard digest == artifactSHA256, LocalMaxxingRuntimeActivation.isSHA256(digest),
              proof.path == proof.resolvingSymlinksInPath().path else { return }
        let parent = proof.deletingLastPathComponent()
        let event = parent.appendingPathComponent(digest + ".native." + UUID().uuidString + ".json")
        let pending = parent.appendingPathComponent(digest + ".pending." + UUID().uuidString)
        var payload: [String: Any] = ["version": 1, "kind": "runtime_native_action",
            "artifact_sha256": digest, "host_pid": getpid(), "session": session,
            "action": action, "observed_at": Date().timeIntervalSince1970,
            "runtime_bundle_id": Bundle.main.bundleIdentifier ?? "",
            "runtime_version": Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? ""]
        if let value {
            payload["value_sha256"] = SHA256.hash(data: Data(value.utf8)).map { String(format: "%02x", $0) }.joined()
        }
        for key in ["filename", "size_bytes", "file_sha256", "destination_path", "authorization"] {
            if let value = metadata[key] { payload[key] = value }
        }
        do {
            let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
            let descriptor = open(pending.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
            guard descriptor >= 0 else { throw CocoaError(.fileWriteUnknown) }
            let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            try handle.write(contentsOf: data)
            try handle.synchronize()
            try handle.close()
            try FileManager.default.moveItem(at: pending, to: event)
            let directory = open(parent.path, O_RDONLY | O_NOFOLLOW)
            if directory >= 0 { _ = fsync(directory); _ = Darwin.close(directory) }
        } catch {
            NSLog("LocalMaxxing native observation could not be saved: %@", String(describing: type(of: error)))
        }
    }

    static func exportFixtureDirectory(artifactSHA256: String, planSHA256: String,
                                       arguments: [String] = ProcessInfo.processInfo.arguments) throws -> URL {
        // Use and launch probes are mutually exclusive. Native workflow use
        // must bind its own phase proof, never require the legacy launch flag.
        let launch = try LocalMaxxingRuntimeLaunchProbe(arguments: arguments)
        guard LocalMaxxingRuntimeActivation.isSHA256(planSHA256),
              LocalMaxxingRuntimeActivation.isSHA256(artifactSHA256),
              let request = launch.useRequest else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        let proof = URL(fileURLWithPath: request.proofPath)
        guard proof.path == request.proofPath,
              proof.lastPathComponent == artifactSHA256 + "." + request.phase.rawValue + ".json",
              proof.path == proof.resolvingSymlinksInPath().path,
              LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(proof.deletingLastPathComponent()) else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        let directory = proof.deletingLastPathComponent()
            .appendingPathComponent(artifactSHA256 + ".exports." + planSHA256.prefix(12) + "." + UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false,
                                                attributes: [.posixPermissions: 0o700])
        guard LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(directory) else {
            throw LocalMaxxingRuntimeUseError.proofPathInvalid
        }
        return directory
    }
}
