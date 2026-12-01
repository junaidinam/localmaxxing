import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeDependencyProbeTests: XCTestCase {
    private func fixture(_ body: String, test: (URL) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent(UUID().uuidString + ".app")
        let core = root.appendingPathComponent(LocalMaxxingRuntimeDependencyProbe.corePath)
        try FileManager.default.createDirectory(at: core.deletingLastPathComponent(), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try Data(("#!/bin/sh\n" + body + "\n").utf8).write(to: core)
        try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: core.path)
        try test(root)
    }

    func testForwardsOnlyTheEmbeddedCoreReceipt() throws {
        try fixture("[ \"$1\" = runtime-dependency-identity ] && [ \"$2\" = --json ] || exit 9\nprintf '{\"fixture\":true}'") { root in
            let result = LocalMaxxingRuntimeDependencyProbe.run(arguments: ["runtime-dependency-identity", "--json"], bundleURL: root)
            XCTAssertEqual(result.exitCode, 0)
            XCTAssertEqual(String(data: result.output, encoding: .utf8), "{\"fixture\":true}")
        }
    }

    func testRejectsAdditionalArgumentsAndSymlinkedHelper() throws {
        try fixture("exit 99") { root in
            let invalid = LocalMaxxingRuntimeDependencyProbe.run(arguments: ["runtime-dependency-identity", "--json", "--root", "/"], bundleURL: root)
            XCTAssertEqual(invalid.exitCode, 64)
            let core = root.appendingPathComponent(LocalMaxxingRuntimeDependencyProbe.corePath)
            try FileManager.default.removeItem(at: core)
            try FileManager.default.createSymbolicLink(atPath: core.path, withDestinationPath: "/bin/echo")
            let linked = LocalMaxxingRuntimeDependencyProbe.run(arguments: LocalMaxxingRuntimeDependencyProbe.arguments, bundleURL: root)
            XCTAssertEqual(linked.exitCode, 66)
        }
    }

    func testRejectsFailedEmptyAndOversizedResponses() throws {
        let cases: [(String, Int32)] = [("exit 7", 7), ("exit 0", 65), ("printf '%s' '" + String(repeating: "x", count: 65_537) + "'", 65)]
        for (body, status) in cases {
            try fixture(body) { root in
                let result = LocalMaxxingRuntimeDependencyProbe.run(arguments: LocalMaxxingRuntimeDependencyProbe.arguments, bundleURL: root)
                XCTAssertEqual(result.exitCode, status)
                XCTAssertTrue(result.output.isEmpty)
            }
        }
    }

    func testTimeoutStopsTheChild() throws {
        try fixture("exec /bin/sleep 10") { root in
            let start = ProcessInfo.processInfo.systemUptime
            let result = LocalMaxxingRuntimeDependencyProbe.run(arguments: LocalMaxxingRuntimeDependencyProbe.arguments, bundleURL: root, timeout: 0.03)
            XCTAssertEqual(result.exitCode, 124)
            XCTAssertLessThan(ProcessInfo.processInfo.systemUptime - start, 1)
        }
    }
}
