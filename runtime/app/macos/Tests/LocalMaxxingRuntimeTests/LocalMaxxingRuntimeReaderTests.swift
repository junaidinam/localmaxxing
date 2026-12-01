import Foundation
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeReaderTests: XCTestCase {
    func testMarkdownReaderCreatesChaptersAndSafePlainText() throws {
        let source = """
        # Northern Signal

        A *quiet* opening with [a label](https://example.com).

        ## Chapter One

        The harbor lights moved.
        """
        let document = try LocalMaxxingRuntimeReaderDocument.parse(Data(source.utf8))
        XCTAssertEqual(document.chapters.map(\.title), ["Northern Signal", "Chapter One"])
        XCTAssertFalse(document.attributedText.string.contains("https://example.com"))
        XCTAssertTrue(document.attributedText.string.contains("a label"))
        XCTAssertTrue(document.attributedText.string.contains("quiet"))
    }

    func testSearchWrapsAndIgnoresCase() throws {
        let text = "First harbor. Second HARBOR."
        XCTAssertEqual(
            LocalMaxxingRuntimeReaderDocument.searchRange(
                in: text, query: "harbor", after: 8
            )?.location,
            21
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeReaderDocument.searchRange(
                in: text, query: "harbor", after: text.utf16.count
            )?.location,
            6
        )
    }

    func testRegistryAdvertisesOnlyImplementedPassiveProfiles() {
        XCTAssertEqual(
            LocalMaxxingRuntimeRendererRegistry.supportedProfiles,
            [
                "reader-v1",
                "document-v1",
                "research-report-v1",
                "data-explorer-v1",
                "media-viewer-v1",
                "collection-v1",
                "artifact-browser-v1",
            ]
        )
    }

    func testEveryPassiveProfileHasAClosedViewerCapabilityContract() {
        XCTAssertEqual(
            Set(LocalMaxxingRuntimeViewerProfileContract.capabilities.keys),
            LocalMaxxingRuntimeRendererRegistry.supportedProfiles
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeViewerProfileContract.capabilities["reader-v1"],
            [
                .sidebar, .search, .zoom, .readingTheme, .bookmark,
                .exportPrimary, .inspector,
            ]
        )
        XCTAssertEqual(
            LocalMaxxingRuntimeViewerProfileContract.capabilities["data-explorer-v1"],
            [.search, .exportPrimary, .inspector]
        )
        XCTAssertNil(
            LocalMaxxingRuntimeViewerProfileContract.capabilities["web-app-v1"]
        )
    }

    func testPresentationStateSeparatesStableAndDigestBoundKeys() {
        let stable = LocalMaxxingRuntimePresentationState.stableKey(
            appID: "ai.localmaxxing.book",
            component: "sidebar-visible"
        )
        let first = LocalMaxxingRuntimePresentationState.anchorKey(
            appID: "ai.localmaxxing.book",
            artifactSHA256: String(repeating: "a", count: 64),
            component: "reader"
        )
        let second = LocalMaxxingRuntimePresentationState.anchorKey(
            appID: "ai.localmaxxing.book",
            artifactSHA256: String(repeating: "b", count: 64),
            component: "reader"
        )
        XCTAssertTrue(stable.hasPrefix("LocalMaxxing.Runtime.Viewer."))
        XCTAssertNotEqual(first, second)
        XCTAssertFalse(stable.contains("ai.localmaxxing.book"))
    }

    func testDocumentHTMLIsConvertedWithoutActiveContent() {
        let source = "<h1>Report</h1><script>alert('x')</script><p>Safe &amp; readable.</p>"
        let output = LocalMaxxingRuntimeDocumentModel.stripHTML(source)
        XCTAssertTrue(output.contains("Report"))
        XCTAssertTrue(output.contains("Safe & readable."))
        XCTAssertFalse(output.contains("alert"))
        XCTAssertFalse(output.contains("<script"))
    }

    func testDataExplorerParsesBoundedCSVAndJSON() throws {
        let csv = try LocalMaxxingRuntimeDataSet.parse(
            Data("name,score\nAda,10\nLin,12\n".utf8),
            mediaType: "text/csv"
        )
        XCTAssertEqual(csv.headers, ["name", "score"])
        XCTAssertEqual(csv.rows[1], ["Lin", "12"])
        XCTAssertFalse(csv.truncated)

        let json = try LocalMaxxingRuntimeDataSet.parse(
            Data("[{\"city\":\"Oslo\",\"temp\":7}]".utf8),
            mediaType: "application/json"
        )
        XCTAssertEqual(json.headers, ["city", "temp"])
        XCTAssertEqual(json.rows, [["Oslo", "7"]])
    }

    func testPortableActivationValidatesNeutralRoleAndPassivePolicy() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let package = root.appendingPathComponent("Book.lmxapp")
        XCTAssertTrue(FileManager.default.createFile(atPath: package.path, contents: Data([0])))
        let request = try LocalMaxxingRuntimeDocumentRequest(url: package)
        let digest = String(repeating: "a", count: 64)
        let cache = root.appendingPathComponent(digest, isDirectory: true)
        let payloadDigest = String(repeating: "b", count: 64)
        let object: [String: Any] = [
            "schema_version": 2,
            "canonical_artifact_path": package.path,
            "artifact_sha256": digest,
            "cache_path": cache.path,
            "cache_manifest_sha256": String(repeating: "c", count: 64),
            "resource_namespace": digest,
            "content_root_path": cache.appendingPathComponent("content").path,
            "entry_resource_path": "payload/manuscript/book.md",
            "app_id": "ai.localmaxxing.book",
            "name": "Book",
            "version": "1.0.0",
            "artifact_role": "published_outcome",
            "readiness": "product_ready",
            "product_ready": true,
            "legacy_role": false,
            "runtime_kind": "portable_outcome",
            "launch_mode": "native_renderer",
            "resource_transport": "sealed-cache",
            "navigation_policy": "passive-content-only",
            "network_policy": "none",
            "filesystem_policy": "read-only-payload",
            "window": [
                "width": 960, "height": 720,
                "minimum_width": 560, "minimum_height": 420,
            ],
            "acceptance_workflows": [],
            "cache_reused": false,
            "document_kind": "portable_outcome",
            "presentation_profile": "reader-v1",
            "primary_artifact_id": "manuscript",
            "artifacts": [[
                "artifact_id": "manuscript",
                "role": "primary_manuscript",
                "presentation_role": "primary",
                "path": "payload/manuscript/book.md",
                "media_type": "text/markdown",
                "sha256": payloadDigest,
                "size_bytes": 10,
            ]],
        ]
        let data = try JSONSerialization.data(withJSONObject: object)
        let activation = try JSONDecoder().decode(LocalMaxxingRuntimeActivation.self, from: data)
        XCTAssertNoThrow(try activation.validate(for: request))
        XCTAssertTrue(activation.isPortableOutcome)
        XCTAssertEqual(activation.primaryArtifactURL.path, cache.appendingPathComponent("content/payload/manuscript/book.md").path)
    }
}
