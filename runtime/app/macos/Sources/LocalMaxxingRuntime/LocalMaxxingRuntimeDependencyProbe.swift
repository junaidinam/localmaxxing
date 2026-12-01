import Darwin
import Foundation

/// A fixed, headless command run by the sandboxed host so its embedded core
/// inherits the same sandbox as during ordinary Runtime use.
enum LocalMaxxingRuntimeDependencyProbe {
    static let command = "runtime-dependency-identity"
    static let arguments = [command, "--json"]
    static let corePath = "Contents/Resources/localmaxxing-runtime-core/localmaxxing-runtime"
    static let maximumBytes = 65_536

    struct Result {
        let exitCode: Int32
        let output: Data
    }

    static func run(
        arguments selected: [String],
        bundleURL: URL,
        timeout: TimeInterval = 8
    ) -> Result {
        func failure(_ code: Int32) -> Result { Result(exitCode: code, output: Data()) }
        guard selected == arguments else { return failure(64) }
        let executable = bundleURL.appendingPathComponent(corePath).standardizedFileURL
        guard executable.resolvingSymlinksInPath() == executable,
              let values = try? executable.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
              values.isRegularFile == true, values.isSymbolicLink != true,
              FileManager.default.isExecutableFile(atPath: executable.path) else {
            return failure(66)
        }
        let process = Process()
        process.executableURL = executable
        process.arguments = arguments
        let allowed = Set(["PATH", "TMPDIR", "LANG", "LC_ALL"])
        process.environment = ProcessInfo.processInfo.environment.filter { allowed.contains($0.key) }
        process.environment?["PYTHONDONTWRITEBYTECODE"] = "1"
        process.currentDirectoryURL = URL(fileURLWithPath: "/", isDirectory: true)
        process.standardInput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        let descriptor = pipe.fileHandleForReading.fileDescriptor
        let flags = Darwin.fcntl(descriptor, F_GETFL)
        guard flags >= 0, Darwin.fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0 else {
            return failure(70)
        }
        defer {
            if process.isRunning {
                Darwin.kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
        }
        do { try process.run() } catch { return failure(70) }
        try? pipe.fileHandleForWriting.close()
        let deadline = ProcessInfo.processInfo.systemUptime + min(8, max(0.01, timeout))
        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 8192)
        while true {
            if ProcessInfo.processInfo.systemUptime >= deadline { return failure(124) }
            let count = buffer.withUnsafeMutableBytes {
                Darwin.read(descriptor, $0.baseAddress!, $0.count)
            }
            if count > 0 {
                guard output.count + count <= maximumBytes else { return failure(65) }
                output.append(contentsOf: buffer.prefix(count))
            } else if count == 0 && !process.isRunning {
                break
            } else if count < 0 && errno != EAGAIN && errno != EINTR {
                return failure(70)
            } else {
                usleep(10_000)
            }
        }
        guard process.terminationReason == .exit, process.terminationStatus == 0 else {
            return failure(process.terminationReason == .exit ? process.terminationStatus : 128 + process.terminationStatus)
        }
        guard !output.isEmpty else { return failure(65) }
        return Result(exitCode: 0, output: output)
    }
}
