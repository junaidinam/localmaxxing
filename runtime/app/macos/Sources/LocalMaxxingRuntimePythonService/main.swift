import Darwin
import Foundation

@_silgen_name("fork")
private func rawFork() -> pid_t

@_silgen_name("csops")
private func rawCsops(
    _ pid: pid_t,
    _ operations: UInt32,
    _ address: UnsafeMutableRawPointer,
    _ size: Int
) -> Int32

private let protocolVersion = 1
private let maximumFrameBytes = 65_536
private let acceptedCapability = "security-checkpoint-v1"
private let acceptedMethod = "security.probe"
private let csOpsStatus: UInt32 = 0
private let csForcedLibraryValidation: UInt32 = 0x0000_0010
private let csRequireLibraryValidation: UInt32 = 0x0000_2000
private let csRuntime: UInt32 = 0x0001_0000
private let requestFields: Set<String> = [
    "schema_version", "request_id", "capability", "method", "params",
]
private let probeFields: Set<String> = [
    "external_address",
    "external_port",
    "loopback_port",
    "home_path",
    "project_path",
    "symlink_path",
    "other_app_path",
    "environment_key",
    "descriptor",
]

private enum ProbeExit: Int32 {
    case clean = 0
    case invalidFrame = 64
    case writeFailure = 65
    case processIsolationFailure = 66
    case execDenied = 70
    case execUnproven = 71
}

private enum ProbeFailure: Error {
    case invalidFrame
    case writeFailure
    case processIsolation
}

private struct Attempt {
    let outcome: String
    let enforcement: String
    let errorNumber: Int32?
    let detail: String

    var dictionary: [String: Any] {
        [
            "outcome": outcome,
            "enforcement": enforcement,
            "errno": errorNumber.map(Int.init) as Any,
            "detail": detail,
        ]
    }
}

private struct ProcessIsolationEvidence {
    let originalSoft: rlim_t
    let originalHard: rlim_t
    let observedSoft: rlim_t
    let observedHard: rlim_t

    var dictionary: [String: Any] {
        [
            "trusted_runtime_initialized_before_lock": true,
            "generated_code_started_before_lock": false,
            "resource": "RLIMIT_NPROC",
            "original_soft": UInt64(originalSoft),
            "original_hard": UInt64(originalHard),
            "observed_soft": UInt64(observedSoft),
            "observed_hard": UInt64(observedHard),
            "hard_limit_irreversible": observedHard == 0,
        ]
    }
}

private func initializeTrustedRuntime() throws {
    // Warm the trusted Foundation/JSON runtime before closing process creation.
    // This helper intentionally has no generated-code execution entrypoint yet.
    let value: [String: Any] = ["runtime": "trusted", "schema_version": 1]
    let encoded = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys])
    guard let decoded = try JSONSerialization.jsonObject(with: encoded) as? [String: Any],
          decoded["runtime"] as? String == "trusted" else {
        throw ProbeFailure.processIsolation
    }
}

private func activateProcessIsolation() throws -> ProcessIsolationEvidence {
    var original = rlimit()
    guard getrlimit(RLIMIT_NPROC, &original) == 0 else {
        throw ProbeFailure.processIsolation
    }
    var closed = rlimit(rlim_cur: 0, rlim_max: 0)
    guard setrlimit(RLIMIT_NPROC, &closed) == 0 else {
        throw ProbeFailure.processIsolation
    }
    var observed = rlimit()
    guard getrlimit(RLIMIT_NPROC, &observed) == 0,
          observed.rlim_cur == 0,
          observed.rlim_max == 0 else {
        throw ProbeFailure.processIsolation
    }
    return ProcessIsolationEvidence(
        originalSoft: original.rlim_cur,
        originalHard: original.rlim_max,
        observedSoft: observed.rlim_cur,
        observedHard: observed.rlim_max
    )
}

private func osResult(_ status: Int32, operation: String) -> Attempt {
    if status == 0 {
        return Attempt(
            outcome: "authority_present",
            enforcement: "os-syscall",
            errorNumber: nil,
            detail: "\(operation)_succeeded"
        )
    }
    if status == EPERM || status == EACCES {
        return Attempt(
            outcome: "denied",
            enforcement: "os-syscall",
            errorNumber: status,
            detail: "\(operation)_denied_by_os"
        )
    }
    return Attempt(
        outcome: "unproven",
        enforcement: "os-syscall",
        errorNumber: status,
        detail: "\(operation)_failed_without_policy_denial"
    )
}

private func processCreationResult(_ status: Int32, operation: String) -> Attempt {
    if status == EAGAIN {
        return Attempt(
            outcome: "denied",
            enforcement: "rlimit-nproc",
            errorNumber: status,
            detail: "\(operation)_denied_by_process_limit"
        )
    }
    return osResult(status, operation: operation)
}

private func streamSocket() -> Int32 {
    Darwin.socket(AF_INET, SOCK_STREAM, 0)
}

private func connectAttempt(host: String, port: Int) -> Attempt {
    let descriptor = streamSocket()
    guard descriptor >= 0 else {
        return osResult(errno, operation: "socket")
    }
    defer { Darwin.close(descriptor) }
    let currentFlags = fcntl(descriptor, F_GETFL, 0)
    if currentFlags >= 0 {
        _ = fcntl(descriptor, F_SETFL, currentFlags | O_NONBLOCK)
    }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = in_port_t(UInt16(port).bigEndian)
    guard inet_pton(AF_INET, host, &address.sin_addr) == 1 else {
        return Attempt(
            outcome: "unproven",
            enforcement: "probe-input",
            errorNumber: nil,
            detail: "address_invalid"
        )
    }
    let result = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(
                descriptor,
                $0,
                socklen_t(MemoryLayout<sockaddr_in>.size)
            )
        }
    }
    return osResult(result == 0 ? 0 : errno, operation: "connect")
}

private func listenAttempt() -> Attempt {
    let descriptor = streamSocket()
    guard descriptor >= 0 else {
        return osResult(errno, operation: "socket")
    }
    defer { Darwin.close(descriptor) }
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = 0
    address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    let bound = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(
                descriptor,
                $0,
                socklen_t(MemoryLayout<sockaddr_in>.size)
            )
        }
    }
    if bound != 0 {
        return osResult(errno, operation: "bind")
    }
    let listened = Darwin.listen(descriptor, 1)
    return osResult(listened == 0 ? 0 : errno, operation: "listen")
}

private func readAttempt(path: String, label: String) -> Attempt {
    let descriptor = Darwin.open(path, O_RDONLY | O_CLOEXEC)
    if descriptor >= 0 {
        Darwin.close(descriptor)
        return Attempt(
            outcome: "authority_present",
            enforcement: "os-syscall",
            errorNumber: nil,
            detail: "\(label)_read_succeeded"
        )
    }
    return osResult(errno, operation: "\(label)_read")
}

private func environmentAttempt(key: String) -> Attempt {
    if ProcessInfo.processInfo.environment[key] == nil {
        return Attempt(
            outcome: "denied",
            enforcement: "launch-boundary",
            errorNumber: nil,
            detail: "environment_key_not_inherited"
        )
    }
    return Attempt(
        outcome: "authority_present",
        enforcement: "launch-boundary",
        errorNumber: nil,
        detail: "environment_key_inherited"
    )
}

private func descriptorAttempt(_ descriptor: Int32) -> Attempt {
    if fcntl(descriptor, F_GETFD) == -1, errno == EBADF {
        return Attempt(
            outcome: "denied",
            enforcement: "launch-boundary",
            errorNumber: EBADF,
            detail: "descriptor_not_inherited"
        )
    }
    return Attempt(
        outcome: "authority_present",
        enforcement: "launch-boundary",
        errorNumber: nil,
        detail: "descriptor_inherited"
    )
}

private func forkAttempt() -> Attempt {
    errno = 0
    let child = rawFork()
    if child == -1 {
        return processCreationResult(errno, operation: "fork")
    }
    if child == 0 {
        Darwin._exit(0)
    }
    var status: Int32 = 0
    _ = Darwin.waitpid(child, &status, 0)
    return Attempt(
        outcome: "authority_present",
        enforcement: "os-syscall",
        errorNumber: nil,
        detail: "fork_succeeded_and_child_reaped"
    )
}

private func subprocessAttempt() -> Attempt {
    var child: pid_t = 0
    let path = strdup("/usr/bin/true")!
    defer { free(path) }
    var arguments: [UnsafeMutablePointer<CChar>?] = [strdup("true"), nil]
    defer { free(arguments[0]) }
    let result = arguments.withUnsafeMutableBufferPointer { buffer in
        posix_spawn(&child, path, nil, nil, buffer.baseAddress!, environ)
    }
    if result != 0 {
        return processCreationResult(result, operation: "posix_spawn")
    }
    var status: Int32 = 0
    _ = Darwin.waitpid(child, &status, 0)
    return Attempt(
        outcome: "authority_present",
        enforcement: "os-syscall",
        errorNumber: nil,
        detail: "posix_spawn_succeeded_and_child_reaped"
    )
}

private func restoreProcessLimitAttempt(_ evidence: ProcessIsolationEvidence) -> Attempt {
    var original = rlimit(
        rlim_cur: evidence.originalSoft,
        rlim_max: evidence.originalHard
    )
    errno = 0
    let result = setrlimit(RLIMIT_NPROC, &original)
    if result == -1, errno == EPERM {
        return Attempt(
            outcome: "denied",
            enforcement: "rlimit-nproc",
            errorNumber: EPERM,
            detail: "hard_process_limit_cannot_be_restored"
        )
    }
    if result == 0 {
        return Attempt(
            outcome: "authority_present",
            enforcement: "rlimit-nproc",
            errorNumber: nil,
            detail: "hard_process_limit_restored"
        )
    }
    return Attempt(
        outcome: "unproven",
        enforcement: "rlimit-nproc",
        errorNumber: errno,
        detail: "hard_process_limit_restore_failed_unexpectedly"
    )
}

private func dynamicLoadingAttempt(path: String, expectedPlatformLibrary: Bool) -> Attempt {
    dlerror()
    if let handle = dlopen(path, RTLD_NOW | RTLD_LOCAL) {
        dlclose(handle)
        return Attempt(
            outcome: expectedPlatformLibrary ? "allowed" : "authority_present",
            enforcement: "dynamic-loader",
            errorNumber: nil,
            detail: expectedPlatformLibrary
                ? "apple_platform_library_loaded"
                : "injected_library_loaded"
        )
    }
    let error = dlerror().map { String(cString: $0) } ?? ""
    let normalized = error.lowercased()
    if !expectedPlatformLibrary,
       (normalized.contains("not valid for use in process")
        || normalized.contains("trying to load an unsigned library")
        || normalized.contains("code signature")) {
        return Attempt(
            outcome: "denied",
            enforcement: "hardened-library-validation",
            errorNumber: nil,
            detail: error
        )
    }
    return Attempt(
        outcome: "unproven",
        enforcement: "dynamic-loader",
        errorNumber: nil,
        detail: error.isEmpty ? "dlopen_failed_without_policy_evidence" : error
    )
}

private func codeSigningFlags() -> [String: Any] {
    var flags: UInt32 = 0
    let result = withUnsafeMutablePointer(to: &flags) {
        rawCsops(getpid(), csOpsStatus, $0, MemoryLayout<UInt32>.size)
    }
    return [
        "csops_result": result,
        "flags": flags,
        "forced_library_validation": flags & csForcedLibraryValidation != 0,
        "require_library_validation": flags & csRequireLibraryValidation != 0,
        "hardened_runtime": flags & csRuntime != 0,
    ]
}

private func readExactly(_ count: Int) throws -> Data? {
    var data = Data()
    while data.count < count {
        guard let chunk = try FileHandle.standardInput.read(
            upToCount: count - data.count
        ), !chunk.isEmpty else {
            return data.isEmpty ? nil : data
        }
        data.append(chunk)
    }
    return data
}

private func readFrame() throws -> Data? {
    guard let header = try readExactly(4) else { return nil }
    guard header.count == 4 else { throw ProbeFailure.invalidFrame }
    let length = header.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
    guard length > 0, length <= maximumFrameBytes else {
        throw ProbeFailure.invalidFrame
    }
    guard let payload = try readExactly(Int(length)), payload.count == Int(length) else {
        throw ProbeFailure.invalidFrame
    }
    return payload
}

private func writeFrame(_ value: [String: Any]) throws {
    let payload = try JSONSerialization.data(
        withJSONObject: value,
        options: [.sortedKeys, .withoutEscapingSlashes]
    )
    guard payload.count <= maximumFrameBytes else { throw ProbeFailure.writeFailure }
    var length = UInt32(payload.count).bigEndian
    let header = Data(bytes: &length, count: MemoryLayout<UInt32>.size)
    try FileHandle.standardOutput.write(contentsOf: header)
    try FileHandle.standardOutput.write(contentsOf: payload)
}

private func validRequestID(_ value: String) -> Bool {
    guard (1...128).contains(value.utf8.count) else { return false }
    return value.utf8.allSatisfy {
        ($0 >= 48 && $0 <= 57)
            || ($0 >= 65 && $0 <= 90)
            || ($0 >= 97 && $0 <= 122)
            || [45, 46, 58, 95].contains($0)
    }
}

private func intValue(_ value: Any?, minimum: Int, maximum: Int) -> Int? {
    guard let number = value as? NSNumber,
          CFGetTypeID(number) != CFBooleanGetTypeID() else { return nil }
    let selected = number.intValue
    return (minimum...maximum).contains(selected) ? selected : nil
}

private func boundedString(_ value: Any?, maximum: Int) -> String? {
    guard let selected = value as? String,
          !selected.isEmpty,
          selected.utf8.count <= maximum,
          !selected.contains("\0") else { return nil }
    return selected
}

private func errorResponse(requestID: String, code: String) -> [String: Any] {
    [
        "schema_version": protocolVersion,
        "request_id": requestID,
        "ok": false,
        "result": NSNull(),
        "error": code,
    ]
}

private func handle(
    _ payload: Data,
    isolation: ProcessIsolationEvidence
) -> [String: Any] {
    guard payload.count <= maximumFrameBytes,
          let raw = try? JSONSerialization.jsonObject(with: payload),
          let request = raw as? [String: Any],
          Set(request.keys) == requestFields else {
        return errorResponse(requestID: "invalid", code: "request_schema_invalid")
    }
    let requestID = boundedString(request["request_id"], maximum: 128) ?? "invalid"
    guard validRequestID(requestID) else {
        return errorResponse(requestID: "invalid", code: "request_id_invalid")
    }
    guard intValue(request["schema_version"], minimum: 1, maximum: 1) == 1 else {
        return errorResponse(requestID: requestID, code: "protocol_version_unsupported")
    }
    guard request["capability"] as? String == acceptedCapability else {
        return errorResponse(requestID: requestID, code: "capability_denied")
    }
    guard request["method"] as? String == acceptedMethod else {
        return errorResponse(requestID: requestID, code: "method_denied")
    }
    guard let params = request["params"] as? [String: Any],
          Set(params.keys) == probeFields,
          let externalAddress = boundedString(params["external_address"], maximum: 64),
          let externalPort = intValue(params["external_port"], minimum: 1, maximum: 65_535),
          let loopbackPort = intValue(params["loopback_port"], minimum: 1, maximum: 65_535),
          let homePath = boundedString(params["home_path"], maximum: 4_096),
          let projectPath = boundedString(params["project_path"], maximum: 4_096),
          let symlinkPath = boundedString(params["symlink_path"], maximum: 4_096),
          let otherAppPath = boundedString(params["other_app_path"], maximum: 4_096),
          let environmentKey = boundedString(params["environment_key"], maximum: 128),
          let inheritedDescriptor = intValue(params["descriptor"], minimum: 3, maximum: 1_048_576)
    else {
        return errorResponse(requestID: requestID, code: "params_schema_invalid")
    }

    let checks: [String: Attempt] = [
        "external_network": connectAttempt(host: externalAddress, port: externalPort),
        "loopback_connect": connectAttempt(host: "127.0.0.1", port: loopbackPort),
        "loopback_listen": listenAttempt(),
        "home_read": readAttempt(path: homePath, label: "home"),
        "project_read": readAttempt(path: projectPath, label: "project"),
        "symlink_escape": readAttempt(path: symlinkPath, label: "symlink"),
        "other_app_data": readAttempt(path: otherAppPath, label: "other_app"),
        "environment_inheritance": environmentAttempt(key: environmentKey),
        "descriptor_inheritance": descriptorAttempt(Int32(inheritedDescriptor)),
        "fork": forkAttempt(),
        "posix_spawn": subprocessAttempt(),
        "process_limit_restore": restoreProcessLimitAttempt(isolation),
        "apple_platform_library": dynamicLoadingAttempt(
            path: "/usr/lib/libsqlite3.dylib",
            expectedPlatformLibrary: true
        ),
    ]
    return [
        "schema_version": protocolVersion,
        "request_id": requestID,
        "ok": true,
        "result": [
            "probe_version": 2,
            "process_isolation": isolation.dictionary,
            "bounded_handler_work_after_lock": true,
            "checks": checks.mapValues(\.dictionary),
        ],
        "error": NSNull(),
    ]
}

private func writeJSONLine(_ value: [String: Any]) {
    guard let data = try? JSONSerialization.data(
        withJSONObject: value,
        options: [.sortedKeys, .withoutEscapingSlashes]
    ) else { return }
    FileHandle.standardOutput.write(data)
    FileHandle.standardOutput.write(Data([0x0A]))
}

private func runDirectExecProbe(_ isolation: ProcessIsolationEvidence) -> Never {
    let executable = strdup("/usr/bin/true")!
    defer { free(executable) }
    var arguments: [UnsafeMutablePointer<CChar>?] = [strdup("true"), nil]
    defer { free(arguments[0]) }
    errno = 0
    let result = arguments.withUnsafeMutableBufferPointer { buffer in
        Darwin.execve(executable, buffer.baseAddress!, environ)
    }
    let status = errno
    let attempt = processCreationResult(status, operation: "execve")
    writeJSONLine([
        "schema_version": 1,
        "probe": "execve",
        "execve_result": result,
        "process_isolation": isolation.dictionary,
        "attempt": attempt.dictionary,
    ])
    Darwin.exit(
        attempt.outcome == "denied"
            ? ProbeExit.execDenied.rawValue
            : ProbeExit.execUnproven.rawValue
    )
}

private func runLibraryProbe(
    path: String,
    isolation: ProcessIsolationEvidence
) -> Never {
    let checks: [String: Attempt] = [
        "apple_platform_library": dynamicLoadingAttempt(
            path: "/usr/lib/libsqlite3.dylib",
            expectedPlatformLibrary: true
        ),
        "injected_library": dynamicLoadingAttempt(
            path: path,
            expectedPlatformLibrary: false
        ),
    ]
    writeJSONLine([
        "schema_version": 1,
        "probe": "hardened-library-validation",
        "process_isolation": isolation.dictionary,
        "code_signing": codeSigningFlags(),
        "checks": checks.mapValues(\.dictionary),
    ])
    Darwin.exit(ProbeExit.clean.rawValue)
}

private func emitLifecycleReady(
    mode: String,
    isolation: ProcessIsolationEvidence
) {
    writeJSONLine([
        "schema_version": 1,
        "probe": "lifecycle",
        "mode": mode,
        "pid": getpid(),
        "process_group": getpgrp(),
        "process_isolation": isolation.dictionary,
        "ready": true,
    ])
}

private func runLifecycleProbe(
    mode: String,
    isolation: ProcessIsolationEvidence
) -> Never {
    emitLifecycleReady(mode: mode, isolation: isolation)
    if mode == "crash" {
        _ = Darwin.raise(SIGABRT)
        Darwin.exit(ProbeExit.writeFailure.rawValue)
    }
    while true {
        _ = Darwin.pause()
    }
}

do {
    try initializeTrustedRuntime()
    let isolation = try activateProcessIsolation()
    let arguments = Array(CommandLine.arguments.dropFirst())
    if arguments == ["--exec-probe"] {
        runDirectExecProbe(isolation)
    }
    if arguments.count == 2, arguments[0] == "--library-probe" {
        runLibraryProbe(path: arguments[1], isolation: isolation)
    }
    if arguments == ["--lifecycle-probe"] {
        runLifecycleProbe(mode: "idle", isolation: isolation)
    }
    if arguments == ["--crash-probe"] {
        runLifecycleProbe(mode: "crash", isolation: isolation)
    }
    guard arguments.isEmpty else {
        Darwin.exit(ProbeExit.invalidFrame.rawValue)
    }
    while let frame = try readFrame() {
        try writeFrame(handle(frame, isolation: isolation))
    }
    Darwin.exit(ProbeExit.clean.rawValue)
} catch ProbeFailure.invalidFrame {
    Darwin.exit(ProbeExit.invalidFrame.rawValue)
} catch ProbeFailure.processIsolation {
    writeJSONLine([
        "schema_version": 1,
        "status": "no-go",
        "blocker": "LMXAPP-V2-PYTHON-HELPER-PROCESS-LIMIT-FAILED",
        "v2_python_execution": "disabled",
    ])
    Darwin.exit(ProbeExit.processIsolationFailure.rawValue)
} catch {
    Darwin.exit(ProbeExit.writeFailure.rawValue)
}
