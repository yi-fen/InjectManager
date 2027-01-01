import XCTest
@testable import InjectManager

final class Build42ProductionRecoveryTests: XCTestCase {
    func testFilesystemEvidenceAdapterHashesOnlyRegularFilesInsideManagedRoot() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let file = root.appendingPathComponent("plugin.dylib")
        try Data("managed-evidence".utf8).write(to: file)
        let adapter = ManagedDeploymentFileEvidenceAdapter(allowedRoot: root)
        let result = try await adapter.sha256ByDestination(paths: [file.path])
        XCTAssertEqual(result[file.path], SHA256Digest.hex(Data("managed-evidence".utf8)))
    }

    func testFilesystemEvidenceAdapterRejectsPathOutsideManagedRoot() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let outside = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data("outside".utf8).write(to: outside)
        defer { try? FileManager.default.removeItem(at: outside) }
        do {
            _ = try await ManagedDeploymentFileEvidenceAdapter(allowedRoot: root).sha256ByDestination(paths: [outside.path])
            XCTFail("Expected root confinement")
        } catch is ManagedFileEvidenceError { }
    }

    func testInstallJobRequiresExplicitResolutionAfterReconciliation() throws {
        let job = InstallJob(id: InstallJobID("build42-job"), operation: .update)
        let pending = try InstallJobReducer.reduce(job, event: .reconciliationRequired(code: "CROSS_STORE_PENDING"))
        XCTAssertEqual(pending.state, .needsReconciliation)
        let committed = try InstallJobReducer.reduce(pending, event: .reconciliationConfirmedCommitted)
        XCTAssertEqual(committed.state, .completed)
        XCTAssertEqual(committed.revision, pending.revision + 1)
    }

    func testStartupRecoveryDoesNotAutomaticallyRollbackInterruptedTransaction() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let receipt = E6DeploymentReceipt(transactionID: "12345678-1234-1234-1234-123456789012",
            completedOperationCount: 1, artifacts: [E6DeploymentArtifactReceipt(destinationPath: "/tmp/plugin",
                backupPath: "/tmp/backup", previousSHA256: String(repeating: "a", count: 64),
                installedSHA256: String(repeating: "b", count: 64))])
        let entry = E6LifecycleJournalEntry(journalID: receipt.transactionID, packageIdentifier: "im.managed.test",
            operation: .update, state: .rollbackRequired, deploymentReceipt: receipt)
        try await journal.save(entry)
        let service = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: NoopBuild42Writer()), journal: journal)
        let result = try await service.reconcileUnfinishedTransactions()
        XCTAssertEqual(result.first?.state, .reconciliationRequired)
        let persisted = try await journal.load(journalID: entry.journalID)
        XCTAssertEqual(persisted?.state, .reconciliationRequired)
    }
}

private struct NoopBuild42Writer: E6SystemWritePort, E6DeploymentRollbackPort {
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        E6DeploymentReceipt(transactionID: plan.jobID.rawValue, completedOperationCount: plan.operations.count, artifacts: [])
    }
    func rollback(_ receipt: E6DeploymentReceipt) throws { XCTFail("Startup recovery must not invoke rollback") }
}
