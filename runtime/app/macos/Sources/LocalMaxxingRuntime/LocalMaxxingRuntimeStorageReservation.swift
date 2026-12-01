import Foundation
import Darwin

enum LocalMaxxingRuntimeStorageReservationError: String, Error, LocalizedError {
    case invalidRoot = "runtime_storage_reservation_root_invalid"
    case missingHelper = "runtime_storage_reservation_helper_missing"
    case pipeUnavailable = "runtime_storage_reservation_pipe_unavailable"
    case launchFailed = "runtime_storage_reservation_launch_failed"
    case admissionInvalid = "runtime_storage_reservation_reply_invalid"
    case admissionDenied = "runtime_storage_reservation_denied"
    case helperExited = "runtime_storage_reservation_helper_exited"
    case timedOut = "runtime_storage_reservation_timeout"
    case helperStopped = "runtime_storage_reservation_helper_stopped"

    var errorDescription: String? {
        "Runtime storage admission failed (\(rawValue)). Existing application records are preserved."
    }
}

// The bundled backend owns the shared policy, precharge ledger and OS lease.
// Native code owns copy bounds and retains this handle for the entire write.
final class LocalMaxxingRuntimeStorageReservation {
    private let process: Process
    private let input: Pipe
    private let output: Pipe

    static func canonicalRoot(_ root: URL) throws -> String {
        guard root.path.hasPrefix("/"),
              root.standardizedFileURL == root.resolvingSymlinksInPath(),
              let resolved = Darwin.realpath(root.path, nil) else {
            throw LocalMaxxingRuntimeStorageReservationError.invalidRoot
        }
        defer { free(resolved) }
        // Foundation standardizes system aliases differently from Python's
        // strict Path.resolve admission. Send the actual POSIX spelling; never
        // weaken the helper's canonical-root check to accommodate an alias.
        return String(cString: resolved)
    }

    init(root: URL, bytes: Int64, bundleURL: URL = Bundle.main.bundleURL) throws {
        guard bytes >= 0, bytes <= 64 * 1024 * 1024,
              root.standardizedFileURL == root.resolvingSymlinksInPath() else {
            throw LocalMaxxingRuntimeStorageReservationError.invalidRoot
        }
        let executable = bundleURL.appendingPathComponent(
            "Contents/Resources/localmaxxing-runtime-core/localmaxxing-runtime")
        guard executable.standardizedFileURL == executable.resolvingSymlinksInPath(),
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            throw LocalMaxxingRuntimeStorageReservationError.missingHelper
        }
        process = Process()
        input = Pipe()
        output = Pipe()
        let canonicalRoot = try Self.canonicalRoot(root)
        process.executableURL = executable
        process.arguments = ["native-storage-reservation", "--root", canonicalRoot, "--bytes", String(bytes)]
        let allowed = Set(["PATH", "TMPDIR", "LANG", "LC_ALL"])
        process.environment = ProcessInfo.processInfo.environment.filter { allowed.contains($0.key) }
        process.environment?["PYTHONDONTWRITEBYTECODE"] = "1"
        process.currentDirectoryURL = URL(fileURLWithPath: canonicalRoot, isDirectory: true)
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do {
            let fd = output.fileHandleForReading.fileDescriptor
            let flags = Darwin.fcntl(fd, F_GETFL)
            guard flags >= 0, Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else {
                throw LocalMaxxingRuntimeStorageReservationError.pipeUnavailable
            }
            do { try process.run() }
            catch { throw LocalMaxxingRuntimeStorageReservationError.launchFailed }
            try input.fileHandleForReading.close()
            try output.fileHandleForWriting.close()
            let deadline = ProcessInfo.processInfo.systemUptime + 8
            var response = Data()
            var buffer = [UInt8](repeating: 0, count: 64)
            while ProcessInfo.processInfo.systemUptime < deadline {
                let count = buffer.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress!, $0.count) }
                if count > 0 {
                    response.append(contentsOf: buffer.prefix(count))
                    guard response.count <= 64 else { throw LocalMaxxingRuntimeStorageReservationError.admissionInvalid }
                    if response.contains(10) {
                        if response == Data("LMX-STORAGE-DENIED-1\n".utf8) {
                            throw LocalMaxxingRuntimeStorageReservationError.admissionDenied
                        }
                        guard response == Data("LMX-STORAGE-ADMITTED-1\n".utf8) else {
                            throw LocalMaxxingRuntimeStorageReservationError.admissionInvalid
                        }
                        guard process.isRunning else { throw LocalMaxxingRuntimeStorageReservationError.helperExited }
                        return
                    }
                } else if count == 0 {
                    throw LocalMaxxingRuntimeStorageReservationError.helperExited
                } else if count < 0 && errno != EAGAIN && errno != EINTR {
                    throw LocalMaxxingRuntimeStorageReservationError.pipeUnavailable
                }
                usleep(10_000)
            }
            throw LocalMaxxingRuntimeStorageReservationError.timedOut
        } catch {
            close()
            throw error
        }
    }

    func check() throws {
        guard process.isRunning else { throw LocalMaxxingRuntimeStorageReservationError.helperStopped }
    }

    func close() {
        try? input.fileHandleForWriting.close()
        if process.isRunning {
            // EOF is the normal release protocol. Killing on cleanup is safe:
            // the caller has already finished or abandoned its bounded write.
            let deadline = ProcessInfo.processInfo.systemUptime + 0.25
            while process.isRunning && ProcessInfo.processInfo.systemUptime < deadline { usleep(1_000) }
            if process.isRunning { Darwin.kill(process.processIdentifier, SIGKILL) }
            process.waitUntilExit()
        }
        try? input.fileHandleForReading.close()
        try? output.fileHandleForReading.close()
        try? output.fileHandleForWriting.close()
    }

    deinit { close() }
}
