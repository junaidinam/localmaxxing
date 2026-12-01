import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeFlowTests: XCTestCase {
    func testWorkflowLaunchProbeSelectsOnlyWorkflowDocument() throws {
        let digest = String(repeating: "a", count: 64)
        let document = "/private/tmp/Fixture.lmxflow"
        let proof = "/private/tmp/\(digest).json"
        let arguments = [
            document,
            LocalMaxxingRuntimeWorkflowLaunchProbe.proofArgument,
            proof,
            LocalMaxxingRuntimeWorkflowLaunchProbe.closeAfterReadyArgument,
            "/private/tmp/Legacy.lmxapp",
        ]

        let probe = try XCTUnwrap(
            LocalMaxxingRuntimeWorkflowLaunchProbe.configured(arguments: arguments)
        )

        XCTAssertEqual(probe.requestedProofPath, proof)
        XCTAssertTrue(probe.closeAfterReady)
        XCTAssertEqual(
            LocalMaxxingRuntimeWorkflowLaunchProbe.documentArguments(arguments),
            [document]
        )
    }

    func testWorkflowPreparationIsRetiredAtDocumentBoundary() throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let document = root.appendingPathComponent("Fixture.lmxflow")
        XCTAssertTrue(
            FileManager.default.createFile(atPath: document.path, contents: Data())
        )
        XCTAssertThrowsError(try LocalMaxxingRuntimeDocumentRequest(url: document)) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeDocumentError,
                .unsupportedExtension
            )
        }
    }

    func testWorkflowActivationIsRetiredAtDocumentBoundary() throws {
        let root = try temporaryRoot()
        defer { try? FileManager.default.removeItem(at: root) }
        let document = root.appendingPathComponent("Fixture.lmxflow")
        XCTAssertTrue(
            FileManager.default.createFile(atPath: document.path, contents: Data())
        )
        XCTAssertThrowsError(try LocalMaxxingRuntimeDocumentRequest(url: document)) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeDocumentError,
                .unsupportedExtension
            )
        }
    }

    func testTerminalRuntimeCommandLeavesNoCommandChild() async throws {
        let plan = LocalMaxxingRuntimeCommandPlan(
            executableURL: URL(fileURLWithPath: "/usr/bin/true"),
            arguments: [],
            environment: [:]
        )
        let result = try await LocalMaxxingRuntimeActivationClient.run(plan)
        XCTAssertEqual(result.exitCode, 0)
        XCTAssertTrue(result.output.isEmpty)
    }

    private func temporaryRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
            at: root,
            withIntermediateDirectories: true
        )
        return root
    }

}
