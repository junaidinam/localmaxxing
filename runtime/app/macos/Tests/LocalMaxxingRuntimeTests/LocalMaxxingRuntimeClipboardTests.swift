import Foundation
import XCTest
@testable import LocalMaxxingRuntime

@MainActor
final class LocalMaxxingRuntimeClipboardTests: XCTestCase {
    func testWriteBoundaryRequiresHostConfirmationAndRejectsReplay() throws {
        var written: [String] = []
        var confirmed = false
        let bridge = LocalMaxxingRuntimeClipboard(namespace: "bound", appName: "TaxMate",
            writer: { written.append($0); return true }, confirm: { _, _ in confirmed = true; return true })
        let request: [String: Any] = ["version": 1, "session": bridge.session, "request_id": "1", "text": "97.99"]
        XCTAssertEqual(bridge.write(request, mainFrame: false, scheme: "app-resource", host: "bound")["ok"] as? Bool, false)
        XCTAssertFalse(confirmed)
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "other")["ok"] as? Bool, false)
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["ok"] as? Bool, true)
        XCTAssertTrue(confirmed)
        XCTAssertEqual(written, ["97.99"])
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "clipboard_request_replayed")
        bridge.close(configuration: nil)
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "clipboard_session_closed")
    }

    func testOversizedFakeGestureAndCancellationNeverWrite() throws {
        let bridge = LocalMaxxingRuntimeClipboard(namespace: "bound", appName: "TaxMate",
            writer: { _ in XCTFail("unapproved write"); return false }, confirm: { _, _ in false })
        var request: [String: Any] = ["version": 1, "session": bridge.session, "request_id": "1", "text": String(repeating: "x", count: 16385)]
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "clipboard_request_invalid")
        request["text"] = "97.99"; request["userGesture"] = true
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "clipboard_request_invalid")
        request.removeValue(forKey: "userGesture")
        XCTAssertEqual(bridge.write(request, mainFrame: true, scheme: "app-resource", host: "bound")["error"] as? String, "clipboard_cancelled")
    }
}
