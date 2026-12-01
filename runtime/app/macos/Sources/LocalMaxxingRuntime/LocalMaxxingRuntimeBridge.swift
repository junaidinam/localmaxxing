import AppKit
import Foundation
import UniformTypeIdentifiers
import WebKit

@MainActor
final class LocalMaxxingRuntimeBridge: NSObject, WKScriptMessageHandlerWithReply {
    static let handlerName = "localmaxxingBridge"
    private let namespace: String
    private let admittedMethods: Set<String>
    private let fileGrants: [String: LocalMaxxingRuntimePythonFileGrant]
    private let session: LocalMaxxingRuntimePythonSession
    private var qualificationFileReceipts: [String: [String: Any]] = [:]
    private var closed = false
    private(set) var activeRequestCount = 0
    private(set) var handlerOutcomeGeneration = 0
    private(set) var lastHandlerFailureCode: String?

    var hasActiveRequests: Bool { activeRequestCount > 0 }

    init(
        namespace: String,
        admittedMethods: [String],
        fileGrants: [LocalMaxxingRuntimePythonFileGrant],
        session: LocalMaxxingRuntimePythonSession
    ) {
        self.namespace = namespace
        self.admittedMethods = Set(admittedMethods)
        self.fileGrants = Dictionary(
            uniqueKeysWithValues: fileGrants.map { ($0.grantID, $0) }
        )
        self.session = session
    }

    func install(on configuration: WKWebViewConfiguration) {
        configuration.userContentController.addScriptMessageHandler(
            self,
            contentWorld: .page,
            name: Self.handlerName
        )
        configuration.userContentController.addUserScript(
            WKUserScript(
                source: Self.source(sessionID: session.sessionID),
                injectionTime: .atDocumentStart,
                forMainFrameOnly: true,
                in: .page
            )
        )
    }

    func close(configuration: WKWebViewConfiguration? = nil) {
        guard !closed else { return }
        closed = true
        configuration?.userContentController.removeScriptMessageHandler(
            forName: Self.handlerName,
            contentWorld: .page
        )
        session.close()
    }

    func installQualificationFixture(
        _ fixture: LocalMaxxingRuntimeUseFixturePayload
    ) async throws {
        guard !closed, fileGrants.count == 1,
              let grant = fileGrants.values.first else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let suffix: String
        switch fixture.contract.mediaType {
        case "text/csv": suffix = ".csv"
        case "application/json": suffix = ".json"
        case "text/tab-separated-values": suffix = ".tsv"
        case "text/plain": suffix = ".txt"
        default:
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        guard grant.mediaTypes.contains(fixture.contract.mediaType),
              grant.extensions.contains(suffix),
              fixture.data.count <= grant.maxSizeBytes else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let receipt = try await session.installFileGrant(
            grant,
            filename: "fixture-\(fixture.contract.id)\(suffix)",
            data: fixture.data
        )
        qualificationFileReceipts[grant.grantID] = receipt
    }

    func userContentController(
        _ userContentController: WKUserContentController,
        didReceive message: WKScriptMessage
    ) async -> (Any?, String?) {
        guard !closed,
              message.name == Self.handlerName,
              message.frameInfo.isMainFrame,
              message.frameInfo.securityOrigin.protocol == "app-resource",
              message.frameInfo.securityOrigin.host == namespace,
              let frame = message.body as? [String: Any],
              Set(frame.keys) == Set([
                "schema_version", "session_id", "request_id", "method", "params"
              ]),
              frame["schema_version"] as? Int == 1,
              frame["session_id"] as? String == session.sessionID,
              let requestID = frame["request_id"] as? String,
              requestID.range(
                of: #"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$"#,
                options: .regularExpression
              ) != nil,
              let bridgeMethod = frame["method"] as? String,
              let payload = frame["params"] as? [String: Any],
              JSONSerialization.isValidJSONObject(payload)
        else {
            return (nil, "native_bridge_frame_invalid")
        }
        activeRequestCount += 1
        defer { activeRequestCount -= 1 }
        if bridgeMethod == "files.select.v1" {
            guard Set(payload.keys) == ["grant_id"],
                  let grantID = payload["grant_id"] as? String,
                  let grant = fileGrants[grantID] else {
                return (nil, "native_bridge_file_grant_denied")
            }
            if let receipt = qualificationFileReceipts.removeValue(
                forKey: grantID
            ) {
                return (receipt, nil)
            }
            do {
                return (try await selectFile(grant), nil)
            } catch let error as LocalMaxxingRuntimePythonError {
                return (nil, error.rawValue)
            } catch {
                return (nil, "native_bridge_file_selection_failed")
            }
        }
        guard bridgeMethod == "handler.invoke.v1",
              Set(payload.keys) == Set(["method", "params"]),
              let method = payload["method"] as? String,
              admittedMethods.contains(method),
              let params = payload["params"] as? [String: Any],
              JSONSerialization.isValidJSONObject(params)
        else {
            return (nil, "native_bridge_frame_invalid")
        }
        guard !closed else { return (nil, "native_bridge_closed") }
        do {
            let result = try await session.invoke(
                requestID: requestID,
                method: method,
                params: params
            )
            guard JSONSerialization.isValidJSONObject(["result": result]) else {
                recordHandlerOutcome(failureCode: "python_handler_result_invalid")
                return (nil, "native_bridge_result_invalid")
            }
            recordHandlerOutcome(failureCode: nil)
            return (result, nil)
        } catch let error as LocalMaxxingRuntimePythonError {
            recordHandlerOutcome(failureCode: error.rawValue)
            return (nil, error.rawValue)
        } catch let error as LocalMaxxingRuntimePythonHelperFailure {
            recordHandlerOutcome(failureCode: error.code)
            return (nil, error.code)
        } catch {
            recordHandlerOutcome(failureCode: "native_python_session_failed")
            return (nil, "native_bridge_handler_failed")
        }
    }

    private func recordHandlerOutcome(failureCode: String?) {
        handlerOutcomeGeneration += 1
        lastHandlerFailureCode = failureCode
    }

    private func selectFile(
        _ grant: LocalMaxxingRuntimePythonFileGrant
    ) async throws -> [String: Any] {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        panel.resolvesAliases = false
        let allowedTypes = grant.extensions.compactMap {
            UTType(filenameExtension: String($0.dropFirst()))
        }
        guard allowedTypes.count == grant.extensions.count else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        panel.allowedContentTypes = allowedTypes
        guard panel.runModal() == .OK, let url = panel.url else {
            throw LocalMaxxingRuntimePythonError.sessionClosed
        }
        let values = try url.resourceValues(
            forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]
        )
        guard values.isRegularFile == true,
              values.isSymbolicLink != true,
              let size = values.fileSize,
              size >= 0,
              size <= grant.maxSizeBytes else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        let data = try Data(contentsOf: url, options: [.mappedIfSafe])
        guard data.count == size else {
            throw LocalMaxxingRuntimePythonError.sessionFrameInvalid
        }
        return try await session.installFileGrant(
            grant,
            filename: url.lastPathComponent,
            data: data
        )
    }

    nonisolated static func source(sessionID: String) -> String {
        let encoded = try! JSONEncoder().encode(sessionID)
        let literal = String(decoding: encoded, as: UTF8.self)
        return #"""
        (() => {
          "use strict";
          const native = window.webkit && window.webkit.messageHandlers
            && window.webkit.messageHandlers.localmaxxingBridge;
          if (!native || typeof native.postMessage !== "function") {
            throw new Error("runtime_bridge_unavailable");
          }
          const sessionID = \#(literal);
          let sequence = 0;
          const post = (method, params) => {
            if (!["handler.invoke.v1", "files.select.v1"].includes(method)
                || !params || typeof params !== "object" || Array.isArray(params)) {
              return Promise.reject(new TypeError("runtime_bridge_request_invalid"));
            }
            sequence += 1;
            const requestID = "bridge-" + Date.now().toString(36) + "-"
              + sequence.toString(36) + "-" + crypto.randomUUID();
            return native.postMessage({
              schema_version: 1,
              session_id: sessionID,
              request_id: requestID,
              method,
              params
            });
          };
          const call = (method, params = {}) => {
            if (method !== "handler.invoke.v1") {
              return Promise.reject(new TypeError("runtime_bridge_request_invalid"));
            }
            return post(method, params);
          };
          const selectFile = (grantID) => {
            if (typeof grantID !== "string" || grantID.length === 0) {
              return Promise.reject(new TypeError("runtime_file_grant_invalid"));
            }
            return post("files.select.v1", { grant_id: grantID });
          };
          Object.defineProperty(window, "lmx", {
            configurable: false,
            enumerable: false,
            writable: false,
            value: Object.freeze({ call, selectFile })
          });
        })();
        """#
    }
}
