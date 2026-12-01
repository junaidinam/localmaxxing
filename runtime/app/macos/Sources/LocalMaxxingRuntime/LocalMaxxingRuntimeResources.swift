import CryptoKit
import Foundation
import WebKit

enum LocalMaxxingRuntimeResourceError: Error, Equatable {
    case invalidCache
    case invalidMarker
    case unsafePath
    case unavailable
    case digestMismatch
    case tooLarge
}

struct LocalMaxxingRuntimeResource {
    let data: Data
    let mimeType: String
    let encoding: String?
}

final class LocalMaxxingRuntimeResourceIndex: @unchecked Sendable {
    static let markerFilename = ".localmaxxing-cache.json"
    static let maximumMarkerBytes = 2 * 1_024 * 1_024
    static let maximumMemberBytes = 32 * 1_024 * 1_024
    static let maximumExpandedBytes = 256 * 1_024 * 1_024
    let activation: LocalMaxxingRuntimeActivation
    private let records: [String: (digest: String, size: Int)]

    init(activation: LocalMaxxingRuntimeActivation) throws {
        self.activation = activation
        try Self.validateRoot(activation)
        let marker = try Self.read(
            activation.cacheURL.appendingPathComponent(Self.markerFilename),
            maximum: Self.maximumMarkerBytes
        )
        guard Self.sha256(marker) == activation.cacheManifestSHA256 else {
            throw LocalMaxxingRuntimeResourceError.digestMismatch
        }
        records = try Self.parse(marker, activation: activation)
        guard records[activation.entryResourcePath] != nil else {
            throw LocalMaxxingRuntimeResourceError.invalidMarker
        }
    }

    func contains(_ url: URL) throws -> Bool {
        records[try relativePath(url)] != nil
    }

    func load(_ url: URL) throws -> LocalMaxxingRuntimeResource {
        let relative = try relativePath(url)
        guard let record = records[relative] else {
            throw LocalMaxxingRuntimeResourceError.unavailable
        }
        let candidate = activation.contentRootURL
            .appendingPathComponent(relative)
        let values = try candidate.resourceValues(forKeys: [
            .fileSizeKey, .isAliasFileKey, .isRegularFileKey, .isSymbolicLinkKey,
        ])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              values.isAliasFile != true, values.fileSize == record.size else {
            throw LocalMaxxingRuntimeResourceError.unavailable
        }
        let canonical = candidate.resolvingSymlinksInPath().standardizedFileURL
        guard canonical == candidate.standardizedFileURL,
              canonical.path.hasPrefix(activation.contentRootURL.path + "/") else {
            throw LocalMaxxingRuntimeResourceError.unsafePath
        }
        let data = try Self.read(canonical, maximum: record.size)
        guard data.count == record.size, Self.sha256(data) == record.digest else {
            throw LocalMaxxingRuntimeResourceError.digestMismatch
        }
        return LocalMaxxingRuntimeResource(
            data: data,
            mimeType: Self.mimeType(relative),
            encoding: Self.textEncoding(relative)
        )
    }

    func relativePath(_ url: URL) throws -> String {
        guard let components = URLComponents(
            url: url,
            resolvingAgainstBaseURL: false
        ), components.scheme == "app-resource",
           components.host == activation.resourceNamespace,
           components.user == nil, components.password == nil,
           components.port == nil else {
            throw LocalMaxxingRuntimeResourceError.unsafePath
        }
        let encoded = components.percentEncodedPath.lowercased()
        guard !encoded.contains("%2f"), !encoded.contains("%5c"),
              !encoded.contains("%00") else {
            throw LocalMaxxingRuntimeResourceError.unsafePath
        }
        let relative = String(components.path.drop(while: { $0 == "/" }))
        guard LocalMaxxingRuntimeActivation.isSafeRelativePath(relative) else {
            throw LocalMaxxingRuntimeResourceError.unsafePath
        }
        return relative
    }

    static let contentSecurityPolicy = [
        "default-src 'none'",
        "script-src app-resource: 'unsafe-inline'",
        "style-src app-resource: 'unsafe-inline'",
        "img-src app-resource: data:",
        "font-src app-resource:",
        "connect-src 'none'",
        "object-src 'none'",
        "frame-src 'none'",
        "worker-src 'none'",
        "base-uri 'none'",
        "form-action 'none'",
    ].joined(separator: "; ")

    private static func validateRoot(
        _ activation: LocalMaxxingRuntimeActivation
    ) throws {
        let cache = try activation.cacheURL.resourceValues(forKeys: [
            .isDirectoryKey, .isAliasFileKey, .isSymbolicLinkKey,
        ])
        let content = try activation.contentRootURL.resourceValues(forKeys: [
            .isDirectoryKey, .isAliasFileKey, .isSymbolicLinkKey,
        ])
        guard cache.isDirectory == true, content.isDirectory == true,
              cache.isAliasFile != true, content.isAliasFile != true,
              cache.isSymbolicLink != true, content.isSymbolicLink != true,
              activation.cacheURL.resolvingSymlinksInPath().standardizedFileURL
                == activation.cacheURL,
              activation.contentRootURL.resolvingSymlinksInPath().standardizedFileURL
                == activation.contentRootURL else {
            throw LocalMaxxingRuntimeResourceError.invalidCache
        }
    }

    private static func parse(
        _ data: Data,
        activation: LocalMaxxingRuntimeActivation
    ) throws -> [String: (digest: String, size: Int)] {
        guard let marker = try JSONSerialization.jsonObject(with: data)
                as? [String: Any],
              marker["schema_version"] as? Int == 2,
              marker["artifact_sha256"] as? String
                == activation.artifactSHA256,
              marker["app_id"] as? String == activation.appID,
              marker["entry_path"] as? String
                == "content/\(activation.entryResourcePath)",
              let members = marker["members"] as? [[String: Any]],
              members.count <= 10_000 else {
            throw LocalMaxxingRuntimeResourceError.invalidMarker
        }
        var output: [String: (digest: String, size: Int)] = [:]
        var previous = ""
        var total = 0
        for member in members {
            guard let path = member["path"] as? String,
                  let digest = member["sha256"] as? String,
                  let size = member["size_bytes"] as? Int,
                  path > previous,
                  LocalMaxxingRuntimeActivation.isSafeRelativePath(path),
                  LocalMaxxingRuntimeActivation.isSHA256(digest),
                  size >= 0, size <= maximumMemberBytes else {
                throw LocalMaxxingRuntimeResourceError.invalidMarker
            }
            previous = path
            total += size
            guard total <= maximumExpandedBytes else {
                throw LocalMaxxingRuntimeResourceError.tooLarge
            }
            if path.hasPrefix("content/") {
                let relative = String(path.dropFirst("content/".count))
                guard LocalMaxxingRuntimeActivation.isSafeRelativePath(relative),
                      output[relative] == nil else {
                    throw LocalMaxxingRuntimeResourceError.invalidMarker
                }
                output[relative] = (digest, size)
            }
        }
        return output
    }

    private static func read(_ url: URL, maximum: Int) throws -> Data {
        guard maximum >= 0 else {
            throw LocalMaxxingRuntimeResourceError.tooLarge
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let data = try handle.read(upToCount: maximum + 1) ?? Data()
        guard data.count <= maximum,
              (try handle.read(upToCount: 1) ?? Data()).isEmpty else {
            throw LocalMaxxingRuntimeResourceError.tooLarge
        }
        return data
    }

    private static func sha256(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func mimeType(_ path: String) -> String {
        switch URL(fileURLWithPath: path).pathExtension.lowercased() {
        case "html", "htm": return "text/html"
        case "css": return "text/css"
        case "js", "mjs": return "text/javascript"
        case "json": return "application/json"
        case "svg": return "image/svg+xml"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "gif": return "image/gif"
        case "webp": return "image/webp"
        case "woff": return "font/woff"
        case "woff2": return "font/woff2"
        case "txt": return "text/plain"
        default: return "application/octet-stream"
        }
    }

    private static func textEncoding(_ path: String) -> String? {
        switch URL(fileURLWithPath: path).pathExtension.lowercased() {
        case "html", "htm", "css", "js", "mjs", "json", "svg", "txt":
            return "utf-8"
        default:
            return nil
        }
    }
}

final class LocalMaxxingRuntimeSchemeHandler: NSObject, WKURLSchemeHandler {
    private let consumerPlan: LocalMaxxingRuntimeUsePlan?
    let index: LocalMaxxingRuntimeResourceIndex

    init(index: LocalMaxxingRuntimeResourceIndex, consumerPlan: LocalMaxxingRuntimeUsePlan? = nil) {
        self.consumerPlan = consumerPlan
        self.index = index
    }

    func webView(_ webView: WKWebView, start task: WKURLSchemeTask) {
        do {
            guard let url = task.request.url else {
                throw LocalMaxxingRuntimeResourceError.unavailable
            }
            let resource = LocalMaxxingRuntimeConsumerTrace.instrument(try index.load(url), plan: consumerPlan)
            var headers = [
                "Content-Type": resource.mimeType,
                "Content-Length": String(resource.data.count),
                "Cache-Control": "no-store",
                "Content-Security-Policy":
                    LocalMaxxingRuntimeResourceIndex.contentSecurityPolicy,
                "X-Content-Type-Options": "nosniff",
            ]
            if let encoding = resource.encoding {
                headers["Content-Type"] =
                    "\(resource.mimeType); charset=\(encoding)"
            }
            guard let response = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: headers
            ) else {
                throw LocalMaxxingRuntimeResourceError.unavailable
            }
            task.didReceive(response)
            task.didReceive(resource.data)
            task.didFinish()
        } catch {
            task.didFailWithError(error)
        }
    }

    func webView(_ webView: WKWebView, stop task: WKURLSchemeTask) {}
}

@MainActor
final class LocalMaxxingRuntimeNavigationPolicy:
    NSObject, WKNavigationDelegate, WKUIDelegate
{
    let namespace: String
    var onReady: (() -> Void)?
    var onFailure: ((Error) -> Void)?

    init(namespace: String) {
        self.namespace = namespace
    }

    func allows(_ url: URL?) -> Bool {
        guard let components = url.flatMap({
            URLComponents(url: $0, resolvingAgainstBaseURL: false)
        }) else {
            return false
        }
        return components.scheme == "app-resource"
            && components.host == namespace
            && components.user == nil
            && components.password == nil
            && components.port == nil
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping @MainActor @Sendable (
            WKNavigationActionPolicy
        ) -> Void
    ) {
        let permitted = action.targetFrame != nil
            && !action.shouldPerformDownload
            && allows(action.request.url)
        if !permitted {
            onFailure?(LocalMaxxingRuntimeUseError.networkRequest)
        }
        decisionHandler(permitted ? .allow : .cancel)
    }

    func webView(
        _ webView: WKWebView,
        decidePolicyFor response: WKNavigationResponse,
        decisionHandler: @escaping @MainActor @Sendable (
            WKNavigationResponsePolicy
        ) -> Void
    ) {
        let permitted = allows(response.response.url)
        if !permitted {
            onFailure?(LocalMaxxingRuntimeUseError.networkRequest)
        }
        decisionHandler(permitted ? .allow : .cancel)
    }

    func webView(
        _ webView: WKWebView,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @MainActor @Sendable (
            URLSession.AuthChallengeDisposition, URLCredential?
        ) -> Void
    ) {
        completionHandler(.cancelAuthenticationChallenge, nil)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        let callback = onReady
        onReady = nil
        callback?()
    }

    func webView(
        _ webView: WKWebView,
        didFail navigation: WKNavigation!,
        withError error: Error
    ) {
        onFailure?(error)
    }

    func webView(
        _ webView: WKWebView,
        didFailProvisionalNavigation navigation: WKNavigation!,
        withError error: Error
    ) {
        onFailure?(error)
    }

    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        onFailure?(LocalMaxxingRuntimeUseError.networkRequest)
        return nil
    }
}
