import AppKit
import CryptoKit
import Darwin
import Foundation
import UniformTypeIdentifiers
import WebKit

/// No app-provided path or gesture flag is authority. Production always asks Save.
@MainActor
final class LocalMaxxingRuntimeExport: NSObject, WKScriptMessageHandlerWithReply {
    nonisolated static let capability = "csv-export-text-v1"
    nonisolated static let filename = "lmx-export-v1.json"
    nonisolated static let maximumBytes = 1_048_576
    private static let sessions = NSMapTable<WKWebView, LocalMaxxingRuntimeExport>.weakToWeakObjects()
    let session = UUID().uuidString
    let namespace: String
    private let appName: String
    private let artifactSHA256: String
    private let fixtureDirectory: URL?
    private let selectDestination: (String, String) -> URL?
    private var lastSequence: UInt64 = 0
    private var pending = false
    private var closed = false
    private var fixtureApprovalDeadline: Date?
    private var lastExport: URL?
    private weak var webView: WKWebView?

    init(namespace: String, appName: String, artifactSHA256: String,
         fixtureDirectory: URL? = nil,
         selectDestination: @escaping (String, String) -> URL? = { app, filename in
             let panel = NSSavePanel()
             panel.title = "Export CSV from \(app)"
             panel.nameFieldStringValue = filename
             panel.allowedContentTypes = [.commaSeparatedText]
             panel.allowsOtherFileTypes = false
             panel.isExtensionHidden = false
             return panel.runModal() == .OK ? panel.url : nil
         }) {
        self.namespace = namespace; self.appName = appName
        self.artifactSHA256 = artifactSHA256; self.fixtureDirectory = fixtureDirectory
        self.selectDestination = selectDestination
    }

    nonisolated static func validFilename(_ value: String) -> Bool {
        guard let match = value.range(of: #"^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,115}\.csv$"#, options: .regularExpression) else { return false }
        return match.lowerBound == value.startIndex && match.upperBound == value.endIndex
    }

    static func contractSupported(_ data: Data) -> Bool {
        guard data.count <= 1024, let value = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              Set(value.keys) == ["version", "capability", "max_text_bytes", "authorization", "media_type", "read"],
              let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
              let size = value["max_text_bytes"] as? NSNumber, CFGetTypeID(size) != CFBooleanGetTypeID(), size.doubleValue == Double(maximumBytes),
              value["capability"] as? String == capability,
              value["authorization"] as? String == "native-save-panel", value["media_type"] as? String == "text/csv",
              let read = value["read"] as? NSNumber, CFGetTypeID(read) == CFBooleanGetTypeID(), !read.boolValue else { return false }
        return true
    }

    func install(on configuration: WKWebViewConfiguration) {
        configuration.userContentController.addScriptMessageHandler(self, contentWorld: .page, name: "lmxExport")
        let script = """
        (() => {
          const session = '\(session)'; let tail = Promise.resolve();
          Object.defineProperty(window, 'lmxExport', {writable:false, configurable:false,
            value:Object.freeze({version:1, saveText(value) {
              const pending = tail.then(async () => {
                if (!value || typeof value !== 'object' || Object.keys(value).sort().join(',') !== 'filename,mime_type,text') throw Error('export_request_invalid');
                const channel = window.webkit.messageHandlers.lmxExport;
                const counter = await channel.postMessage({version:1,session,operation:'sequence'});
                if (!counter?.ok) throw Error(counter?.error || 'export_session_closed');
                const result = await channel.postMessage({version:1,session,request_id:String(Number(counter.sequence)+1),...value});
                if (!result?.ok) throw Error(result?.error || 'export_write_failed');
                return {filename:result.filename,bytes:result.bytes};
              }); tail = pending.catch(() => {}); return pending;
            }})});
        })();
        """
        configuration.userContentController.addUserScript(WKUserScript(source: script, injectionTime: .atDocumentStart, forMainFrameOnly: true))
    }

    func bind(to webView: WKWebView) {
        self.webView = webView
        Self.sessions.setObject(self, forKey: webView)
    }

    static func approveFixture(for webView: WKWebView) -> Bool {
        guard let value = sessions.object(forKey: webView), value.fixtureDirectory != nil, !value.closed else { return false }
        value.fixtureApprovalDeadline = Date().addingTimeInterval(15)
        return true
    }

    static func observation(for webView: WKWebView) throws -> [String: Any]? {
        guard let value = sessions.object(forKey: webView), !value.closed, let file = value.lastExport else { return nil }
        let bytes = try readBack(file)
        guard let text = String(data: bytes, encoding: .utf8) else { throw LocalMaxxingRuntimeUseError.observationFailed }
        return ["filename": file.lastPathComponent, "text": text]
    }

    static func readBack(_ file: URL) throws -> Data {
        guard file.isFileURL, file.standardizedFileURL.path == file.resolvingSymlinksInPath().path else {
            throw CocoaError(.fileReadCorruptFile)
        }
        let parent = open(file.deletingLastPathComponent().path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard parent >= 0 else { throw CocoaError(.fileReadNoPermission) }
        defer { Darwin.close(parent) }
        let descriptor = openat(parent, file.lastPathComponent, O_RDONLY | O_NOFOLLOW)
        guard descriptor >= 0 else { throw CocoaError(.fileReadNoPermission) }
        let handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        defer { try? handle.close() }
        var before = stat(), after = stat()
        guard fstat(descriptor, &before) == 0, before.st_mode & S_IFMT == S_IFREG,
              before.st_nlink == 1, before.st_size >= 0, before.st_size <= maximumBytes else {
            throw CocoaError(.fileReadCorruptFile)
        }
        let bytes = try handle.read(upToCount: maximumBytes + 1) ?? Data()
        guard bytes.count <= maximumBytes, bytes.count == before.st_size,
              fstat(descriptor, &after) == 0, before.st_ino == after.st_ino,
              before.st_dev == after.st_dev, before.st_size == after.st_size,
              before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec else { throw CocoaError(.fileReadCorruptFile) }
        return bytes
    }

    func save(_ body: Any, mainFrame: Bool, scheme: String, host: String) -> [String: Any] {
        func failure(_ reason: String) -> [String: Any] { ["ok": false, "version": 1, "error": reason] }
        guard !closed else { return failure("export_session_closed") }
        guard mainFrame, scheme == "app-resource", host == namespace, !pending else { return failure("export_frame_denied") }
        if let value = body as? [String: Any], Set(value.keys) == ["version", "session", "operation"],
           let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
           value["session"] as? String == session, value["operation"] as? String == "sequence" {
            return ["ok": true, "version": 1, "sequence": String(lastSequence)]
        }
        guard let value = body as? [String: Any], Set(value.keys) == ["version", "session", "request_id", "filename", "mime_type", "text"],
              let version = value["version"] as? NSNumber, CFGetTypeID(version) != CFBooleanGetTypeID(), version.doubleValue == 1,
              value["session"] as? String == session,
              let id = value["request_id"] as? String, let sequence = UInt64(id), String(sequence) == id,
              sequence > 0, sequence <= 9_007_199_254_740_991,
              let filename = value["filename"] as? String, Self.validFilename(filename), value["mime_type"] as? String == "text/csv",
              let text = value["text"] as? String, text.utf8.count <= Self.maximumBytes, !text.contains("\0") else { return failure("export_request_invalid") }
        guard sequence > lastSequence else { return failure("export_request_replayed") }
        lastSequence = sequence; pending = true
        defer { pending = false }
        let destination: URL
        if let fixtureDirectory {
            guard let deadline = fixtureApprovalDeadline, deadline > Date() else { return failure("export_fixture_approval_required") }
            fixtureApprovalDeadline = nil
            let requestDirectory = fixtureDirectory.appendingPathComponent("request-\(sequence)", isDirectory: true)
            do {
                try FileManager.default.createDirectory(at: requestDirectory, withIntermediateDirectories: false,
                                                        attributes: [.posixPermissions: 0o700])
            } catch { return failure("export_fixture_destination_invalid") }
            destination = requestDirectory.appendingPathComponent(filename)
        } else {
            guard let selected = selectDestination(appName, filename) else { return failure("export_cancelled") }
            destination = selected
        }
        guard !closed, destination.isFileURL, Self.validFilename(destination.lastPathComponent),
              destination.standardizedFileURL.path == destination.resolvingSymlinksInPath().path else { return failure("export_destination_invalid") }
        let accessed = destination.startAccessingSecurityScopedResource()
        defer { if accessed { destination.stopAccessingSecurityScopedResource() } }
        do {
            if FileManager.default.fileExists(atPath: destination.path) { _ = try Self.readBack(destination) }
            let bytes = Data(text.utf8)
            try bytes.write(to: destination, options: .atomic)
            let handle = try FileHandle(forWritingTo: destination)
            try handle.synchronize(); try handle.close()
            guard try Self.readBack(destination) == bytes else { return failure("export_readback_failed") }
            lastExport = destination
            LocalMaxxingRuntimeNativeObservations.record("export_approve", artifactSHA256: artifactSHA256, value: text,
                metadata: ["filename": destination.lastPathComponent, "size_bytes": bytes.count,
                           "file_sha256": LocalMaxxingRuntimeUsePlan.sha256(bytes),
                           "destination_path": destination.path, "authorization": fixtureDirectory == nil ? "native-save-panel" : "isolated-use-fixture"])
            return ["ok": true, "version": 1, "request_id": id, "filename": destination.lastPathComponent, "bytes": bytes.count]
        } catch { return failure("export_write_or_readback_failed") }
    }

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) async -> (Any?, String?) {
        guard message.name == "lmxExport" else { return (nil, "export_frame_denied") }
        return (save(message.body, mainFrame: message.frameInfo.isMainFrame,
                     scheme: message.frameInfo.securityOrigin.protocol, host: message.frameInfo.securityOrigin.host), nil)
    }

    func close(configuration: WKWebViewConfiguration?) {
        closed = true; fixtureApprovalDeadline = nil
        if let webView { Self.sessions.removeObject(forKey: webView) }
        configuration?.userContentController.removeScriptMessageHandler(forName: "lmxExport", contentWorld: .page)
    }
}
