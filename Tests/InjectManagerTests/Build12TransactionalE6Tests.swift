import XCTest
import Foundation
@testable import InjectManager

final class Build12TransactionalE6Tests: XCTestCase {
    private func temp() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build12-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    func testReplaceCreatesBackupAndVerifiesReadback() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let targetRoot = root.appendingPathComponent("target", isDirectory: true)
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        let backupRoot = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: targetRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        let target = targetRoot.appendingPathComponent("Filter.plist")
        let artifact = artifactRoot.appendingPathComponent("new.plist")
        try Data("old".utf8).write(to: target); try Data("new".utf8).write(to: artifact)
        let plan = E6DeploymentPlan(jobID: .init("replace-test"), packageIdentity: "test",
            operations: [.init(absoluteVerifiedDestination: target.path, artifactReference: artifact.path,
                expectedSHA256: SHA256Digest.hex(Data("new".utf8)), operationKind: .replaceExisting,
                expectedCurrentSHA256: SHA256Digest.hex(Data("old".utf8)))])
        let receipt = try await TransactionalFileSystemE6Adapter(allowedDestinationRoots: [targetRoot],
            allowedArtifactRoots: [artifactRoot], backupRoot: backupRoot).execute(plan)
        XCTAssertEqual(try Data(contentsOf: target), Data("new".utf8))
        XCTAssertEqual(receipt.completedOperationCount, 1)
        XCTAssertEqual(receipt.verifiedSHA256, [SHA256Digest.hex(Data("new".utf8))])
        let backups = try FileManager.default.contentsOfDirectory(atPath: receipt.backupDirectory!)
        XCTAssertEqual(backups.count, 1)
    }

    func testExplicitRollbackRestoresVerifiedBackup() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let targetRoot = root.appendingPathComponent("target", isDirectory: true)
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        let backupRoot = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: targetRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        let target = targetRoot.appendingPathComponent("config.plist")
        let artifact = artifactRoot.appendingPathComponent("next.plist")
        try Data("before".utf8).write(to: target); try Data("after".utf8).write(to: artifact)
        let adapter = TransactionalFileSystemE6Adapter(allowedDestinationRoots: [targetRoot],
            allowedArtifactRoots: [artifactRoot], backupRoot: backupRoot)
        let plan = E6DeploymentPlan(jobID: .init("rollback-test"), packageIdentity: "test", operations: [.init(
            absoluteVerifiedDestination: target.path, artifactReference: artifact.path,
            expectedSHA256: SHA256Digest.hex(Data("after".utf8)), operationKind: .replaceExisting,
            expectedCurrentSHA256: SHA256Digest.hex(Data("before".utf8)))])
        let receipt = try await adapter.execute(plan)
        try adapter.rollback(receipt)
        XCTAssertEqual(try Data(contentsOf: target), Data("before".utf8))
    }

    func testCompareAndSwapRejectsExternallyChangedDestination() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let targetRoot = root.appendingPathComponent("target", isDirectory: true)
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        try FileManager.default.createDirectory(at: targetRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        let target = targetRoot.appendingPathComponent("file"); let artifact = artifactRoot.appendingPathComponent("new")
        try Data("changed".utf8).write(to: target); try Data("new".utf8).write(to: artifact)
        let plan = E6DeploymentPlan(jobID: .init(), packageIdentity: "test", operations: [.init(
            absoluteVerifiedDestination: target.path, artifactReference: artifact.path,
            expectedSHA256: SHA256Digest.hex(Data("new".utf8)), operationKind: .replaceExisting,
            expectedCurrentSHA256: SHA256Digest.hex(Data("old".utf8)))])
        do {
            _ = try await TransactionalFileSystemE6Adapter(allowedDestinationRoots: [targetRoot],
                allowedArtifactRoots: [artifactRoot], backupRoot: root.appendingPathComponent("backups")).execute(plan)
            XCTFail("Expected compare-and-swap rejection")
        } catch { XCTAssertEqual(try Data(contentsOf: target), Data("changed".utf8)) }
    }

    func testDestinationOutsideAllowListIsRejected() async throws {
        let root = try temp(); defer { try? FileManager.default.removeItem(at: root) }
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        let artifact = artifactRoot.appendingPathComponent("new"); try Data("new".utf8).write(to: artifact)
        let outside = root.appendingPathComponent("outside")
        let plan = E6DeploymentPlan(jobID: .init(), packageIdentity: "test", operations: [.init(
            absoluteVerifiedDestination: outside.path, artifactReference: artifact.path,
            expectedSHA256: SHA256Digest.hex(Data("new".utf8)), operationKind: .install)])
        do {
            _ = try await TransactionalFileSystemE6Adapter(allowedDestinationRoots: [root.appendingPathComponent("allowed")],
                allowedArtifactRoots: [artifactRoot], backupRoot: root.appendingPathComponent("backups")).execute(plan)
            XCTFail("Expected allow-list rejection")
        } catch { XCTAssertFalse(FileManager.default.fileExists(atPath: outside.path)) }
    }
}
