import AppKit
import CryptoKit
import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeIdentityTests: XCTestCase {
    @MainActor
    func testPreparationDrainsOutputLargerThanPipeCapacity() async throws {
        let result = try await LocalMaxxingRuntimeActivationClient.run(.init(
            executableURL: URL(fileURLWithPath: "/bin/dd"),
            arguments: ["if=/dev/zero", "bs=65536", "count=8"], environment: [:]))
        XCTAssertEqual(result.exitCode, 0)
        XCTAssertEqual(result.output.count, 524288)
    }

    @MainActor
    func testPreparationStopsOversizedOutput() async throws {
        do {
            _ = try await LocalMaxxingRuntimeActivationClient.run(.init(
                executableURL: URL(fileURLWithPath: "/bin/dd"),
                arguments: ["if=/dev/zero", "bs=65536", "count=64"], environment: [:]))
            XCTFail("Oversized response accepted")
        } catch {
            XCTAssertEqual(error as? LocalMaxxingRuntimeActivationError, .responseTooLarge)
        }
    }

    func testPreparationFailureRetainsReasonFieldAndReader() {
        let failure = LocalMaxxingRuntimeActivationError.preparationFailure(
            code: "E-PREPARE", reason: "invalid_package_manifest", field: "manifest.data_migrations", build: "22")
        XCTAssertTrue(failure.localizedDescription.contains("manifest.data_migrations"))
        XCTAssertTrue(failure.localizedDescription.contains("Reader: 22"))
    }

    func testRuntimeOwnsDocumentAndIndependentStateRoots() throws {
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.bundleIdentifier, "ai.localmaxxing.runtime")
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.defaultsDomain, "ai.localmaxxing.runtime")
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.applicationSupportRoot, "LocalMaxxing Runtime")
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.cacheRoot, "LocalMaxxing Runtime")
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.logRoot, "LocalMaxxing Runtime")
        XCTAssertEqual(LocalMaxxingRuntimeIdentity.updateChannel, "runtime")

        let plist = try loadPlist(named: "LocalMaxxingRuntime-Info.plist")
        XCTAssertEqual(plist["CFBundleIdentifier"] as? String, "ai.localmaxxing.runtime")
        let types = try XCTUnwrap(plist["CFBundleDocumentTypes"] as? [[String: Any]])
        let first = try XCTUnwrap(types.first)
        XCTAssertEqual(first["CFBundleTypeExtensions"] as? [String], ["lmxapp"])
        XCTAssertEqual(
            first["LSItemContentTypes"] as? [String],
            ["ai.localmaxxing.lmxapp"]
        )
        XCTAssertEqual(types.count, 1)
        let declarations = try XCTUnwrap(
            plist["UTExportedTypeDeclarations"] as? [[String: Any]]
        )
        XCTAssertEqual(declarations.count, 1)
        XCTAssertEqual(
            declarations.first?["UTTypeIdentifier"] as? String,
            "ai.localmaxxing.lmxapp"
        )
    }

    func testRuntimeSandboxEntitlementsAreClosedForOfflineWebKit() throws {
        let runtime = try loadPlist(named: "LocalMaxxingRuntime.entitlements")
        XCTAssertEqual(
            runtime as NSDictionary,
            [
                "com.apple.security.app-sandbox": true,
                "com.apple.security.files.user-selected.read-write": true,
                "com.apple.security.files.bookmarks.app-scope": true,
                "com.apple.security.network.client": true,
            ] as NSDictionary
        )
        let core = try loadPlist(named: "LocalMaxxingRuntimeCore.entitlements")
        XCTAssertEqual(
            core as NSDictionary,
            [
                "com.apple.security.app-sandbox": true,
                "com.apple.security.inherit": true,
            ] as NSDictionary
        )
        XCTAssertNoThrow(try LocalMaxxingRuntimeSandboxAttestation.validate(runtime))
        var server = runtime
        server["com.apple.security.network.server"] = true
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeSandboxAttestation.validate(server)
        ) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeSandboxError,
                .forbiddenEntitlement
            )
        }
        XCTAssertThrowsError(try LocalMaxxingRuntimeSandboxAttestation.validate([:])) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeSandboxError,
                .sandboxMissing
            )
        }
    }

    func testDocumentStagerCopiesIntoControllerRootAndBindsDigest() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let incoming = root.appendingPathComponent("incoming", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let package = root.appendingPathComponent("Fixture.lmxapp")
        let content = Data("sealed-package".utf8)
        try content.write(to: package)
        let request = try LocalMaxxingRuntimeDocumentRequest(url: package)

        let staged = try LocalMaxxingRuntimeDocumentStager.stage(
            request,
            rootURL: incoming
        )
        let digest = SHA256.hash(data: content).map {
            String(format: "%02x", $0)
        }.joined()

        XCTAssertEqual(staged.url.lastPathComponent, "\(digest).lmxapp")
        XCTAssertEqual(try Data(contentsOf: staged.url), content)
        XCTAssertTrue(staged.url.path.hasPrefix(incoming.path + "/"))
        XCTAssertNotEqual(staged.url, request.url)
    }

    func testDocumentRequestAcceptsOnlyRegularLMXAppFiles() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let package = root.appendingPathComponent("Fixture.lmxapp")
        XCTAssertTrue(FileManager.default.createFile(atPath: package.path, contents: Data()))

        XCTAssertEqual(
            try LocalMaxxingRuntimeDocumentRequest(url: package).url,
            package.standardizedFileURL
        )
        let workflow = root.appendingPathComponent("Fixture.lmxflow")
        XCTAssertTrue(
            FileManager.default.createFile(atPath: workflow.path, contents: Data())
        )
        XCTAssertThrowsError(try LocalMaxxingRuntimeDocumentRequest(url: workflow)) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeDocumentError,
                .unsupportedExtension
            )
        }
        XCTAssertThrowsError(
            try LocalMaxxingRuntimeDocumentRequest(
                url: root.appendingPathComponent("Fixture.zip")
            )
        ) {
            XCTAssertEqual(
                $0 as? LocalMaxxingRuntimeDocumentError,
                .unsupportedExtension
            )
        }
    }

    func testRuntimeLaunchProbeArgumentsAreNotOpenedAsDocuments() throws {
        let artifact = "/tmp/Calculator.lmxapp"
        let proof = "/tmp/\(String(repeating: "a", count: 64)).json"
        let arguments = [
            artifact,
            "/tmp/Retired.lmxflow",
            LocalMaxxingRuntimeLaunchProbe.proofArgument,
            proof,
            LocalMaxxingRuntimeLaunchProbe.closeAfterReadyArgument,
        ]

        let probe = try XCTUnwrap(
            LocalMaxxingRuntimeLaunchProbe.configured(arguments: arguments)
        )

        XCTAssertEqual(probe.requestedProofPath, proof)
        XCTAssertTrue(probe.closeAfterReady)
        XCTAssertTrue(probe.runsInBackground)
        XCTAssertEqual(
            LocalMaxxingRuntimeLaunchProbe.documentArguments(arguments),
            [artifact]
        )
    }

    func testOnlySelfClosingProbesSuppressPresentation() throws {
        let proof = [LocalMaxxingRuntimeLaunchProbe.proofArgument, "/tmp/proof.json"]
        XCTAssertFalse(LocalMaxxingRuntimeLaunchProbe.runsInBackground([]))
        XCTAssertFalse(LocalMaxxingRuntimeLaunchProbe.runsInBackground(["/tmp/App.lmxapp"]))
        XCTAssertFalse(LocalMaxxingRuntimeLaunchProbe.runsInBackground(proof))
        XCTAssertFalse(try XCTUnwrap(LocalMaxxingRuntimeLaunchProbe.configured(arguments: proof)).runsInBackground)
        XCTAssertTrue(LocalMaxxingRuntimeLaunchProbe.runsInBackground(
            proof + [LocalMaxxingRuntimeLaunchProbe.closeAfterReadyArgument]))
        XCTAssertTrue(LocalMaxxingRuntimeLaunchProbe.runsInBackground(
            [LocalMaxxingRuntimeLaunchProbe.closeAfterUseArgument]))
        // Presentation policy must not turn malformed automation into valid work.
        XCTAssertThrowsError(try LocalMaxxingRuntimeLaunchProbe.configured(
            arguments: [LocalMaxxingRuntimeLaunchProbe.closeAfterUseArgument]))
    }

    @MainActor
    func testBackgroundPreparationRetainsSizedWindowWithoutShowingIt() throws {
        _ = NSApplication.shared
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let package = root.appendingPathComponent("QuietProbe.lmxapp")
        try Data().write(to: package)
        let controller = LocalMaxxingRuntimeWindowController(
            request: try LocalMaxxingRuntimeDocumentRequest(url: package))
        defer { controller.close() }
        controller.showPreparing(background: true)
        let window = try XCTUnwrap(controller.window)
        XCTAssertFalse(window.isVisible)
        XCTAssertFalse(window.isKeyWindow)
        XCTAssertGreaterThan(window.contentView?.bounds.width ?? 0, 0)
        XCTAssertGreaterThan(window.contentView?.bounds.height ?? 0, 0)
    }

    func testRuntimeUseProbeDeclaresPlanProofAndFixtureResourcesAsControlURLs() throws {
        let digest = String(repeating: "a", count: 64)
        let plan = "/private/tmp/runtime-use/plan.json"
        let proof = "/private/tmp/runtime-use/proofs/\(digest).first.json"
        let fixture = "/private/tmp/runtime-use/fixtures/\(digest)"
        let probe = try XCTUnwrap(LocalMaxxingRuntimeLaunchProbe.configured(
            arguments: [
                LocalMaxxingRuntimeLaunchProbe.usePlanArgument, plan,
                LocalMaxxingRuntimeLaunchProbe.usePlanSHA256Argument, digest,
                LocalMaxxingRuntimeLaunchProbe.usePhaseArgument, "first",
                LocalMaxxingRuntimeLaunchProbe.useProofArgument, proof,
                LocalMaxxingRuntimeLaunchProbe.useFixtureArgument,
                "sample.csv", fixture,
                LocalMaxxingRuntimeLaunchProbe.closeAfterUseArgument,
            ]
        ))

        XCTAssertEqual(
            probe.controlResourceURLs,
            Set([
                URL(fileURLWithPath: plan).standardizedFileURL,
                URL(fileURLWithPath: proof)
                    .deletingLastPathComponent().standardizedFileURL,
                URL(fileURLWithPath: fixture)
                    .deletingLastPathComponent().standardizedFileURL,
                URL(fileURLWithPath: fixture).standardizedFileURL,
            ])
        )
    }

    func testRuntimeLaunchProbeAcceptsCanonicalPrivateTemporaryParent() throws {
        let canonical = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
        XCTAssertTrue(
            LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(canonical)
        )

        let alias = URL(fileURLWithPath: "/tmp", isDirectory: true)
        XCTAssertFalse(
            LocalMaxxingRuntimeLaunchProbe.proofParentIsCanonical(alias)
        )
    }

    func testRuntimeTargetHasNoPrivateControlCapabilities() throws {
        let package = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let sourceRoot = package.appendingPathComponent(
            "Sources/LocalMaxxingRuntime",
            isDirectory: true
        )
        let files = try FileManager.default.contentsOfDirectory(
            at: sourceRoot,
            includingPropertiesForKeys: nil
        ).filter { $0.pathExtension == "swift" }
        for file in files {
            let source = try String(contentsOf: file, encoding: .utf8).lowercased()
            for forbidden in [
                "codex", "ollama", "planner", "task_graph", "blueprint",
                "builder", "signing_key", "subscription", "pricing"
            ] {
                XCTAssertFalse(
                    source.contains(forbidden),
                    "forbidden Runtime capability in \(file.lastPathComponent): \(forbidden)"
                )
            }
        }
    }

    @MainActor
    func testRuntimePreparationUsesExactArgumentsNarrowEnvironmentAndNoShell() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let package = root.appendingPathComponent("Fixture.lmxapp")
        XCTAssertTrue(FileManager.default.createFile(atPath: package.path, contents: Data()))
        let executable = URL(fileURLWithPath: "/Runtime/localmaxxing-runtime")
        let request = try LocalMaxxingRuntimeDocumentRequest(url: package)
        let client = LocalMaxxingRuntimeActivationClient(
            environment: [
                "HOME": "/Users/test",
                "PATH": "/usr/bin",
                "SECRET_TOKEN": "private",
            ],
            cacheRootURL: root.appendingPathComponent("Cache"),
            bundledExecutableURL: executable
        )
        let plan = try client.commandPlan(for: request)
        XCTAssertEqual(plan.executableURL, executable)
        XCTAssertEqual(
            plan.arguments,
            [
                "prepare-open", package.path, "--cache-root",
                root.appendingPathComponent("Cache").path, "--json",
            ]
        )
        XCTAssertEqual(plan.environment, ["HOME": "/Users/test", "PATH": "/usr/bin"])
        XCTAssertFalse(plan.arguments.contains("-c"))
    }

    @MainActor
    func testRuntimeNavigationPolicyAllowsOnlyBoundResourceNamespace() {
        let namespace = String(repeating: "a", count: 64)
        let policy = LocalMaxxingRuntimeNavigationPolicy(namespace: namespace)
        XCTAssertTrue(policy.allows(URL(string: "app-resource://\(namespace)/index.html")))
        XCTAssertFalse(policy.allows(URL(string: "https://example.com/")))
        XCTAssertFalse(policy.allows(URL(fileURLWithPath: "/tmp/index.html")))
        XCTAssertFalse(policy.allows(URL(string: "app-resource://other/index.html")))
        XCTAssertTrue(
            LocalMaxxingRuntimeResourceIndex.contentSecurityPolicy
                .contains("connect-src 'none'")
        )
    }

    private func loadPlist(named name: String) throws -> [String: Any] {
        let package = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let data = try Data(contentsOf: package.appendingPathComponent("Resources/\(name)"))
        return try XCTUnwrap(
            PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any]
        )
    }
}
