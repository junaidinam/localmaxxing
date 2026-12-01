import AppKit
import Foundation
import WebKit
import XCTest
@testable import LocalMaxxingRuntime

@MainActor
final class LocalMaxxingRuntimeExportTests: XCTestCase {
    private func directory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }

    private func request(_ bridge: LocalMaxxingRuntimeExport, sequence: Int = 1, filename: String = "invoices.csv", text: String = "customer,amount\r\nAda,100\r\n") -> [String: Any] {
        ["version": 1, "session": bridge.session, "request_id": String(sequence), "filename": filename,
         "mime_type": "text/csv", "text": text]
    }

    func testNativeSelectedDestinationWritesExactBytesAndRejectsReplay() throws {
        let destination = try directory().appendingPathComponent("invoices.csv")
        var choices = 0
        let bridge = LocalMaxxingRuntimeExport(namespace: "bound", appName: "PayTrack", artifactSHA256: "",
            selectDestination: { _, _ in choices += 1; return destination })
        let payload = request(bridge)
        XCTAssertEqual(bridge.save(payload, mainFrame: false, scheme: "app-resource", host: "bound")["ok"] as? Bool, false)
        XCTAssertEqual(choices, 0)
        XCTAssertEqual(bridge.save(payload, mainFrame: true, scheme: "app-resource", host: "bound")["ok"] as? Bool, true)
        XCTAssertEqual(try Data(contentsOf: destination), Data("customer,amount\r\nAda,100\r\n".utf8))
        XCTAssertEqual(choices, 1)
        XCTAssertEqual(bridge.save(payload, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_request_replayed")
        bridge.close(configuration: nil)
    }

    func testCancelInvalidFilenameOversizeAndSymlinkNeverWrite() throws {
        let directory = try directory()
        let outside = directory.appendingPathComponent("untouched.csv")
        try Data("original".utf8).write(to: outside)
        let symlink = directory.appendingPathComponent("alias.csv")
        try FileManager.default.createSymbolicLink(at: symlink, withDestinationURL: outside)
        let bridge = LocalMaxxingRuntimeExport(namespace: "bound", appName: "PayTrack", artifactSHA256: "", selectDestination: { _, _ in symlink })
        for name in ["../outside.csv", "/tmp/file.csv", ".hidden.csv", "bad\nname.csv", "file.csv\n", "data.txt"] {
            XCTAssertEqual(bridge.save(request(bridge, filename: name), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_request_invalid")
        }
        XCTAssertEqual(bridge.save(request(bridge, text: String(repeating: "x", count: 1_048_577)), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_request_invalid")
        XCTAssertEqual(bridge.save(request(bridge), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_destination_invalid")
        XCTAssertEqual(try String(contentsOf: outside, encoding: .utf8), "original")
        let cancel = LocalMaxxingRuntimeExport(namespace: "bound", appName: "PayTrack", artifactSHA256: "", selectDestination: { _, _ in nil })
        XCTAssertEqual(cancel.save(request(cancel), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_cancelled")
    }

    func testQualifiedFixtureApprovalIsOneShotExactWebViewAndObservedFromFile() async throws {
        let directory = try directory()
        let bridge = LocalMaxxingRuntimeExport(namespace: "bound", appName: "PayTrack", artifactSHA256: "", fixtureDirectory: directory)
        let webView = WKWebView(frame: .zero)
        bridge.bind(to: webView)
        XCTAssertFalse(LocalMaxxingRuntimeExport.approveFixture(for: WKWebView(frame: .zero)))
        XCTAssertEqual(bridge.save(request(bridge), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_fixture_approval_required")
        try await LocalMaxxingRuntimeUseExecutor.perform(.init(id: "approve", kind: "export_approve", arguments: [:]), webView: webView)
        XCTAssertEqual(bridge.save(request(bridge, sequence: 2), mainFrame: true, scheme: "app-resource", host: "bound")["ok"] as? Bool, true)
        let observation = try await LocalMaxxingRuntimeUseExecutor.observe(.init(id: "bytes", kind: "assert_download",
            arguments: ["expected": ["filename": "invoices.csv", "text": "customer,amount\r\nAda,100\r\n"]]), webView: webView)
        XCTAssertTrue(observation.matched)
        XCTAssertEqual(bridge.save(request(bridge, sequence: 3), mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "export_fixture_approval_required")
        let file = directory.appendingPathComponent("request-2/invoices.csv")
        try Data("changed".utf8).write(to: file)
        XCTAssertEqual(try LocalMaxxingRuntimeExport.observation(for: webView)?["text"] as? String, "changed")
        bridge.close(configuration: nil)
        XCTAssertFalse(LocalMaxxingRuntimeExport.approveFixture(for: webView))
    }

    func testClipboardFixtureCopiesToPrivatePasteboardWithoutChangingUsersClipboard() async throws {
        let previous = NSPasteboard.general.string(forType: .string)
        let clipboard = LocalMaxxingRuntimeClipboard.qualification(namespace: "bound", appName: "PayTrack", artifactSHA256: "")
        let webView = WKWebView(frame: .zero)
        clipboard.bind(to: webView)
        let body: [String: Any] = ["version": 1, "session": clipboard.session, "request_id": "1", "text": "Reminder for Ada"]
        XCTAssertFalse(LocalMaxxingRuntimeClipboard.approveFixture(for: WKWebView(frame: .zero)))
        try await LocalMaxxingRuntimeUseExecutor.perform(.init(id: "approve", kind: "clipboard_approve", arguments: [:]), webView: webView)
        XCTAssertEqual(clipboard.write(body, mainFrame: true, scheme: "app-resource", host: "bound")["ok"] as? Bool, true)
        let observation = try await LocalMaxxingRuntimeUseExecutor.observe(.init(id: "copied", kind: "assert_clipboard",
            arguments: ["expected": "Reminder for Ada"]), webView: webView)
        XCTAssertTrue(observation.matched)
        XCTAssertEqual(NSPasteboard.general.string(forType: .string), previous)
        clipboard.close(configuration: nil)
        XCTAssertNil(LocalMaxxingRuntimeClipboard.observation(for: webView))
    }
}
