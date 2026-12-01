import AppKit
import Foundation
import WebKit

/// Host confirmation supplies gesture authority. No JS gesture flag is trusted.
@MainActor
final class LocalMaxxingRuntimeClipboard: NSObject, WKScriptMessageHandlerWithReply {
    private static let sessions = NSMapTable<WKWebView, LocalMaxxingRuntimeClipboard>.weakToWeakObjects()
    static let capability = "clipboard-write-text-v1"
    static let filename = "lmx-clipboard-v1.json"
    nonisolated static let maximumBytes = 16_384
    let namespace: String
    let session = UUID().uuidString
    private let appName: String
    private let artifactSHA256: String
    private let writer: (String) -> Bool
    private let confirm: (String, String) -> Bool
    private var closed = false
    private var pending = false
    private var lastSequence: UInt64 = 0
    private var fixtureApprovalDeadline: Date?
    private var isolatedPasteboard: NSPasteboard?
    private let reader: (() -> String?)?
    private weak var webView: WKWebView?

    init(namespace: String, appName: String, artifactSHA256: String = "",
         writer: @escaping (String) -> Bool = { text in
             NSPasteboard.general.clearContents()
             return NSPasteboard.general.setString(text, forType: .string)
         }, confirm: @escaping (String, String) -> Bool = { app, text in
             let alert = NSAlert()
             alert.messageText = "Copy text from \(app)?"
             alert.informativeText = String(text.prefix(500)) + (text.count > 500 ? "…" : "")
             alert.addButton(withTitle: "Copy")
             alert.addButton(withTitle: "Cancel")
             return alert.runModal() == .alertFirstButtonReturn
         }, reader: (() -> String?)? = nil) {
        self.namespace = namespace; self.appName = appName
        self.artifactSHA256 = artifactSHA256
        self.writer = writer; self.confirm = confirm
        self.reader = reader
    }

    static func qualification(namespace: String, appName: String, artifactSHA256: String) -> LocalMaxxingRuntimeClipboard {
        let board = NSPasteboard.withUniqueName()
        let bridge = LocalMaxxingRuntimeClipboard(namespace: namespace, appName: appName, artifactSHA256: artifactSHA256,
            writer: { text in board.clearContents(); return board.setString(text, forType: .string) && board.string(forType: .string) == text },
            confirm: { _, _ in false }, reader: { board.string(forType: .string) })
        bridge.isolatedPasteboard = board
        return bridge
    }

    func bind(to webView: WKWebView) {
        self.webView = webView; Self.sessions.setObject(self, forKey: webView)
    }

    static func approveFixture(for webView: WKWebView) -> Bool {
        guard let bridge = sessions.object(forKey: webView), bridge.isolatedPasteboard != nil, !bridge.closed else { return false }
        bridge.fixtureApprovalDeadline = Date().addingTimeInterval(15)
        return true
    }

    static func observation(for webView: WKWebView) -> String? {
        guard let bridge = sessions.object(forKey: webView), !bridge.closed else { return nil }
        return bridge.reader?()
    }

    static func contractSupported(_ data: Data) -> Bool {
        guard data.count <= 1024, let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(value.keys) == ["version", "capability", "max_text_bytes", "authorization", "read"],
              let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
              let size = value["max_text_bytes"] as? NSNumber, CFGetTypeID(size) != CFBooleanGetTypeID(), size.doubleValue == Double(maximumBytes),
              value["capability"] as? String == capability,
              value["authorization"] as? String == "native-confirmation",
              let read = value["read"] as? NSNumber, CFGetTypeID(read) == CFBooleanGetTypeID(), !read.boolValue else { return false }
        return true
    }

    func install(on configuration: WKWebViewConfiguration) {
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "lmxClipboard")
        let script = """
        (() => {
          const session = '\(session)';
          let tail = Promise.resolve();
          const clipboard = Object.freeze({version:1, writeText(text) {
            const pending = tail.then(async () => {
              if (typeof text !== 'string') throw new Error('clipboard_text_invalid');
              const channel = window.webkit.messageHandlers.lmxClipboard;
              const counter = await channel.postMessage({version:1, session, operation:'sequence'});
              if (!counter || counter.ok !== true) throw new Error(counter?.error || 'clipboard_session_closed');
              const reply = await channel.postMessage({version:1,
                session, request_id:String(Number(counter.sequence) + 1), text});
              if (!reply || reply.ok !== true) throw new Error(reply?.error || 'clipboard_write_failed');
              return true;
            });
            tail = pending.catch(() => {});
            return pending;
          }});
          Object.defineProperty(window, 'lmxClipboard', {value:clipboard, writable:false, configurable:false});
        })();
        """
        configuration.userContentController.addUserScript(WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: true))
    }

    func write(_ body: Any, mainFrame: Bool, scheme: String, host: String) -> [String: Any] {
        func failure(_ reason: String) -> [String: Any] { ["ok": false, "error": reason, "version": 1] }
        guard !closed else { return failure("clipboard_session_closed") }
        guard mainFrame, scheme == "app-resource", host == namespace, !pending else { return failure("clipboard_frame_denied") }
        // A reloaded document resumes the counter without reading clipboard data.
        if let value = body as? [String: Any], Set(value.keys) == ["version", "session", "operation"],
           let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
           value["session"] as? String == session, value["operation"] as? String == "sequence" {
            return ["ok": true, "version": 1, "sequence": String(lastSequence)]
        }
        guard let value = body as? [String: Any], Set(value.keys) == ["version", "session", "request_id", "text"],
              let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
              value["session"] as? String == session,
              let id = value["request_id"] as? String, let sequence = UInt64(id), String(sequence) == id,
              sequence > 0, sequence <= 9_007_199_254_740_991,
              let text = value["text"] as? String, text.utf8.count <= Self.maximumBytes, !text.contains("\0") else { return failure("clipboard_request_invalid") }
        guard sequence > lastSequence else { return failure("clipboard_request_replayed") }
        lastSequence = sequence; pending = true
        defer { pending = false }
        let approved: Bool
        if isolatedPasteboard != nil {
            approved = fixtureApprovalDeadline.map { $0 > Date() } ?? false
            fixtureApprovalDeadline = nil
        } else { approved = confirm(appName, text) }
        guard approved else {
            LocalMaxxingRuntimeNativeObservations.record("clipboard_cancel", artifactSHA256: artifactSHA256, value: text)
            return failure("clipboard_cancelled")
        }
        guard !closed else { return failure("clipboard_session_closed") }
        guard writer(text) else { return failure("clipboard_write_failed") }
        if let reader, reader() != text { return failure("clipboard_readback_failed") }
        LocalMaxxingRuntimeNativeObservations.record("clipboard_approve", artifactSHA256: artifactSHA256, value: text)
        return ["ok": true, "version": 1, "request_id": id]
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.name == "lmxClipboard" else { return (nil, "clipboard_frame_denied") }
        return (write(message.body, mainFrame: message.frameInfo.isMainFrame,
                      scheme: message.frameInfo.securityOrigin.protocol, host: message.frameInfo.securityOrigin.host), nil)
    }

    func close(configuration: WKWebViewConfiguration?) {
        closed = true
        fixtureApprovalDeadline = nil
        if let webView { Self.sessions.removeObject(forKey: webView) }
        isolatedPasteboard?.releaseGlobally()
        isolatedPasteboard = nil
        configuration?.userContentController.removeScriptMessageHandler(forName: "lmxClipboard", contentWorld: .page)
    }
}
