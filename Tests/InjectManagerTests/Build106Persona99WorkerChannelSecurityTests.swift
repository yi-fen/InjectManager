#if canImport(Darwin)
import XCTest
import Foundation
import Darwin
@testable import InjectManager

final class Build106Persona99WorkerChannelSecurityTests: XCTestCase {
    func testValidatedChannelTruncatesOnlyAfterRegularFileOwnershipChecks() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let directoryFD = root.path.withCString { open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) }
        XCTAssertGreaterThanOrEqual(directoryFD, 0)
        defer { close(directoryFD) }
        let channel = root.appendingPathComponent("response")
        XCTAssertTrue(FileManager.default.createFile(atPath: channel.path, contents: Data("old".utf8),
            attributes: [.posixPermissions: 0o600]))

        let fd = try Persona99WorkerEntrypoint.Persona99WorkerChannelFile.openForValidatedWrite(
            directoryFD: directoryFD, leaf: "response")
        defer { close(fd) }
        XCTAssertEqual(ftruncate(fd, 0), 0)
        XCTAssertEqual("new".withCString { Darwin.write(fd, $0, 3) }, 3)
        XCTAssertEqual(try Data(contentsOf: channel), Data("new".utf8))
    }

    func testHardLinkSubstitutionIsRejectedBeforeAnyTruncation() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let directoryFD = root.path.withCString { open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) }
        XCTAssertGreaterThanOrEqual(directoryFD, 0)
        defer { close(directoryFD) }
        let protected = root.appendingPathComponent("protected")
        let channel = root.appendingPathComponent("response")
        XCTAssertTrue(FileManager.default.createFile(atPath: protected.path, contents: Data("preserve-me".utf8),
            attributes: [.posixPermissions: 0o600]))
        XCTAssertEqual(protected.path.withCString { source in channel.path.withCString { target in link(source, target) } }, 0)

        XCTAssertThrowsError(try Persona99WorkerEntrypoint.Persona99WorkerChannelFile.openForValidatedWrite(
            directoryFD: directoryFD, leaf: "response"))
        XCTAssertEqual(try Data(contentsOf: protected), Data("preserve-me".utf8))
    }

    func testFIFOReplacementDoesNotBlockPrivilegedChannelOpen() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        let directoryFD = root.path.withCString { open($0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW) }
        XCTAssertGreaterThanOrEqual(directoryFD, 0)
        defer { close(directoryFD) }
        let fifo = root.appendingPathComponent("response")
        XCTAssertEqual(fifo.path.withCString { mkfifo($0, mode_t(0o600)) }, 0)

        XCTAssertThrowsError(try Persona99WorkerEntrypoint.Persona99WorkerChannelFile.openForValidatedWrite(
            directoryFD: directoryFD, leaf: "response"))
    }
}
#endif
