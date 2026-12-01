import AppKit
import Foundation
import Darwin

// Avoid the Darwin.flock structure/function name collision in Swift.
@_silgen_name("flock")
func localMaxxingRuntimeFlock(_ descriptor: CInt, _ operation: CInt) -> CInt

enum LocalMaxxingRuntimeStorage {
    static let argument = "--localmaxxing-storage-root"
    private final class Grant: @unchecked Sendable {
        let lock = NSLock()
        var url: URL?
        var leases: [Int32] = []
    }
    private static let grant = Grant()
    private static let bookmarkKey = "runtimeStorageFolderBookmarkV1"

    static func root() throws -> URL {
        grant.lock.lock()
        defer { grant.lock.unlock() }
        if let url = grant.url { return try validate(url) }
        let url: URL
        let arguments = Array(ProcessInfo.processInfo.arguments.dropFirst())
        let indices = arguments.indices.filter { arguments[$0] == argument }
        guard indices.count <= 1 else { throw CocoaError(.fileReadInvalidFileName) }
        var explicitRoot = ProcessInfo.processInfo.environment["LOCALMAXXING_RUNTIME_STORAGE_ROOT"]
        if let index = indices.first {
            guard arguments.indices.contains(index + 1) else { throw CocoaError(.fileReadInvalidFileName) }
            explicitRoot = arguments[index + 1]
        }
        if let configured = explicitRoot, !configured.isEmpty {
            guard (configured as NSString).isAbsolutePath else { throw CocoaError(.fileReadInvalidFileName) }
            url = URL(fileURLWithPath: configured, isDirectory: true)
            _ = url.startAccessingSecurityScopedResource()
        } else if let data = UserDefaults.standard.data(forKey: bookmarkKey) {
            var stale = false
            url = try URL(resolvingBookmarkData: data, options: [.withSecurityScope, .withoutUI], bookmarkDataIsStale: &stale)
            guard url.startAccessingSecurityScopedResource() else {
                throw CocoaError(.fileReadNoPermission, userInfo: [NSLocalizedDescriptionKey:
                    "Runtime could not restore access to its saved storage folder. Select the same folder again; existing records are retained."])
            }
            if stale {
                let renewed = try url.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
                UserDefaults.standard.set(renewed, forKey: bookmarkKey)
            }
        } else {
            throw CocoaError(.fileNoSuchFile, userInfo: [NSLocalizedDescriptionKey: "Choose a Runtime storage folder before opening an application."])
        }
        let selected = try validate(url)
        grant.leases = try acquireLeases(selected)
        grant.url = selected
        return url
    }

    private static func acquireLeases(_ root: URL) throws -> [Int32] {
        var leases: [Int32] = []
        do {
            for relative in ["runs/localmaxxing/maintenance-gate.lock", "runs/localmaxxing/storage/runtime-use.lock"] {
                let path = root.appendingPathComponent(relative)
                guard path == path.resolvingSymlinksInPath() else { throw CocoaError(.fileWriteNoPermission) }
                try FileManager.default.createDirectory(at: path.deletingLastPathComponent(), withIntermediateDirectories: true,
                                                        attributes: [.posixPermissions: 0o700])
                let descriptor = Darwin.open(path.path, O_RDWR | O_CREAT | O_NOFOLLOW, S_IRUSR | S_IWUSR)
                guard descriptor >= 0 else { throw CocoaError(.fileWriteNoPermission) }
                leases.append(descriptor)
                var info = stat()
                guard Darwin.fstat(descriptor, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG,
                      info.st_nlink == 1, info.st_uid == getuid(),
                      localMaxxingRuntimeFlock(descriptor, LOCK_SH | LOCK_NB) == 0 else {
                    throw CocoaError(.fileWriteNoPermission)
                }
            }
            guard !FileManager.default.fileExists(atPath: root.appendingPathComponent("runs/localmaxxing/maintenance/active.json").path) else {
                throw CocoaError(.fileWriteNoPermission)
            }
            return leases
        } catch {
            for descriptor in leases { Darwin.close(descriptor) }
            throw error
        }
    }

    private static func validate(_ url: URL) throws -> URL {
        let selected = url.standardizedFileURL
        guard selected == selected.resolvingSymlinksInPath(),
              selected.path != "/", selected != FileManager.default.homeDirectoryForCurrentUser,
              !FileManager.default.fileExists(atPath: selected.appendingPathComponent(".localmaxxing-restore-incomplete").path),
              !selected.path.hasPrefix(Bundle.main.bundleURL.path + "/"),
              try selected.resourceValues(forKeys: [.isDirectoryKey]).isDirectory == true else {
            throw CocoaError(.fileReadNoPermission)
        }
        return selected
    }

    @MainActor
    static func ensureSelected(interactive: Bool) throws {
        do { _ = try root(); return } catch {
            guard interactive,
                  !ProcessInfo.processInfo.arguments.contains(argument),
                  ProcessInfo.processInfo.environment["LOCALMAXXING_RUNTIME_STORAGE_ROOT"] == nil else { throw error }
        }
        let panel = NSOpenPanel()
        panel.title = "Runtime Storage"
        panel.message = "Choose the folder for application records and cached packages. Existing records are not moved automatically."
        panel.prompt = "Use Folder"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { throw CocoaError(.userCancelled) }
        // Activate the original scoped URL before normalizing it or writing.
        let scoped = url.startAccessingSecurityScopedResource()
        var adopted = false
        defer { if scoped && !adopted { url.stopAccessingSecurityScopedResource() } }
        let selected = try validate(url)
        let bookmark = try selected.bookmarkData(options: .withSecurityScope, includingResourceValuesForKeys: nil, relativeTo: nil)
        grant.lock.lock()
        defer { grant.lock.unlock() }
        let leases = try acquireLeases(selected)
        UserDefaults.standard.set(bookmark, forKey: bookmarkKey)
        for descriptor in grant.leases { Darwin.close(descriptor) }
        grant.leases = leases
        grant.url = selected
        adopted = true
    }

    static func directory(_ relative: String) throws -> URL {
        try directory(relative, under: root())
    }

    static func directory(_ relative: String, under base: URL) throws -> URL {
        guard !relative.hasPrefix("/"),
              !relative.split(separator: "/").contains("..") else {
            throw CocoaError(.fileWriteNoPermission)
        }
        // Foundation standardizes system aliases (for example /private/tmp)
        // while appending a child. Normalize both sides before containment;
        // retain explicit lstat checks below for user-created symlinks.
        let canonicalBase = base.standardizedFileURL
        let selected = canonicalBase.appendingPathComponent(relative, isDirectory: true).standardizedFileURL
        // A bookmark-derived URL can retain a trailing slash while Foundation
        // drops it during resolution of a not-yet-created directory. Compare
        // canonical filesystem paths, not URL presentation metadata.
        guard canonicalBase == canonicalBase.resolvingSymlinksInPath(),
              selected.path.hasPrefix(canonicalBase.path + "/"),
              selected.path == selected.resolvingSymlinksInPath().path else {
            throw CocoaError(.fileWriteNoPermission, userInfo: [NSLocalizedDescriptionKey: "Runtime storage path validation failed before staging the application."])
        }
        // Resolution of a missing leaf does not reliably inspect every existing
        // ancestor. Reject symlinks explicitly, including below a missing leaf.
        var ancestor = selected
        while ancestor.path != canonicalBase.path {
            var info = stat()
            if Darwin.lstat(ancestor.path, &info) == 0 {
                guard (info.st_mode & S_IFMT) == S_IFDIR else {
                    throw CocoaError(.fileWriteNoPermission)
                }
            } else if errno != ENOENT {
                throw CocoaError(.fileWriteNoPermission)
            }
            ancestor.deleteLastPathComponent()
        }
        return selected
    }
}
