import Foundation
import Darwin
import XCTest
@testable import LocalMaxxingRuntime

final class LocalMaxxingRuntimeStorageTests: XCTestCase {
    func testExplicitSystemAliasRootContainsExistingAndMissingChildren() throws {
        let path = "/private/tmp/localmaxxing-storage-" + UUID().uuidString
        let root = URL(fileURLWithPath: path, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let first = try LocalMaxxingRuntimeStorage.directory("runs/staging", under: root)
        try FileManager.default.createDirectory(at: first, withIntermediateDirectories: true)
        let second = try LocalMaxxingRuntimeStorage.directory("runs/staging", under: root)
        XCTAssertEqual(first, second)
        XCTAssertEqual(second.deletingLastPathComponent().deletingLastPathComponent(), root.standardizedFileURL)
        XCTAssertEqual(try LocalMaxxingRuntimeStorageReservation.canonicalRoot(root.standardizedFileURL), path)
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: root)
        XCTAssertThrowsError(try LocalMaxxingRuntimeStorageReservation.canonicalRoot(link))
    }

    func testBookmarkDerivedMissingDirectoryIsAdmittedWithoutCreatingIt() throws {
        let root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let bookmark = try root.bookmarkData(options: .minimalBookmark)
        var stale = false
        let restored = try URL(resolvingBookmarkData: bookmark, options: .withoutUI,
                               bookmarkDataIsStale: &stale)
        let selected = try LocalMaxxingRuntimeStorage.directory(
            "runs/localmaxxing/runtime/staged-documents", under: restored)
        XCTAssertEqual(selected.path, root.standardizedFileURL.path + "/runs/localmaxxing/runtime/staged-documents")
        XCTAssertFalse(FileManager.default.fileExists(atPath: selected.path))
    }

    func testDirectoryRejectsEscapeAndSymlink() throws {
        let root = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertThrowsError(try LocalMaxxingRuntimeStorage.directory("../escape", under: root))
        try FileManager.default.createSymbolicLink(at: root.appendingPathComponent("link"),
                                                  withDestinationURL: root.deletingLastPathComponent())
        XCTAssertThrowsError(try LocalMaxxingRuntimeStorage.directory("link/escape", under: root))
    }
}
