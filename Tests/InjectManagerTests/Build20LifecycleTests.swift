import XCTest
@testable import InjectManager

final class Build20LifecycleTests: XCTestCase {
    func testJournalPersistsAndFiltersCommittedEntries() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        var pending = E6LifecycleJournalEntry(packageIdentifier: "com.example.plugin", operation: .update)
        try await store.save(pending)
        pending.state = .committed; pending.updatedAt = Date(); try await store.save(pending)
        let loaded = try await store.load(journalID: pending.journalID)
        let unfinished = try await store.loadUnfinished()
        XCTAssertEqual(loaded?.state, .committed)
        XCTAssertTrue(unfinished.isEmpty)
    }
    func testJournalRetainsRollbackRequiredTransactions() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        var entry = E6LifecycleJournalEntry(packageIdentifier: "com.example.plugin", operation: .uninstall)
        entry.state = .rollbackRequired; entry.diagnostic = "changed bytes"
        try await store.save(entry)
        let unfinished = try await store.loadUnfinished()
        XCTAssertEqual(unfinished.map(\.journalID), [entry.journalID])
    }
}

private struct Build21NoopE6Writer: E6SystemWritePort, E6DeploymentRollbackPort {
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        E6DeploymentReceipt(transactionID: plan.jobID.rawValue, completedOperationCount: plan.operations.count,
                            artifacts: plan.operations.map { E6DeploymentArtifactReceipt(destinationPath: $0.destinationPath,
                                backupPath: nil, previousSHA256: nil, installedSHA256: $0.expectedSHA256) })
    }
    func rollback(_ receipt: E6DeploymentReceipt) throws {}
}

extension Build20LifecycleTests {
    func testBuild21RecoveryDoesNotBlindlyReplayInterruptedTransactionWithoutReceipt() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let entry = E6LifecycleJournalEntry(packageIdentifier: "com.example.plugin", operation: .update, state: .executing)
        try await journal.save(entry)
        let service = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: Build21NoopE6Writer()), journal: journal)
        let recovered = try await service.reconcileUnfinishedTransactions()
        XCTAssertEqual(recovered.first?.state, .reconciliationRequired)
        XCTAssertTrue(recovered.first?.diagnostic?.contains("避免盲目重放") == true)
        let pending = try await journal.loadUnfinished()
        XCTAssertEqual(pending.first?.state, .reconciliationRequired)
    }
}

extension Build20LifecycleTests {
    func testBuild22JournalPersistsDeploymentPlanAndPerFileCheckpoints() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let operation = E6FileOperation(relativeDestination: "Library/Inject/example.dylib",
                                        artifactReference: "artifact-1", expectedSHA256: String(repeating: "a", count: 64))
        let plan = E6DeploymentPlan(jobID: .init("build22-job"), packageIdentity: "com.example.plugin", operations: [operation])
        let service = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: Build21NoopE6Writer()), journal: journal)
        _ = try await service.update(packageIdentifier: "com.example.plugin", plan: plan)
        let entries = try await journal.loadUnfinished()
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries.first?.state, .inventoryCommitPending)
        let files = try FileManager.default.contentsOfDirectory(at: root, includingPropertiesForKeys: nil)
        let saved = try PropertyListDecoder().decode(E6LifecycleJournalEntry.self, from: Data(contentsOf: files[0]))
        XCTAssertEqual(saved.deploymentPlan, plan)
        XCTAssertEqual(saved.fileCheckpoints?.count, 1)
        XCTAssertEqual(saved.fileCheckpoints?.first?.state, .completed)
        XCTAssertEqual(saved.fileCheckpoints?.first?.observedSHA256, operation.expectedSHA256)
    }

    func testBuild38ManagedUpdateRollbackUpdatesTheSameE6JournalEntry() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let jobID = InstallJobID("managed-update-rollback")
        let operation = E6FileOperation(relativeDestination: "Library/Inject/plugin.dylib",
            artifactReference: "artifact-new", expectedSHA256: String(repeating: "b", count: 64),
            operationKind: .replaceExisting, expectedCurrentSHA256: String(repeating: "a", count: 64))
        let plan = E6DeploymentPlan(jobID: jobID, packageIdentity: "im.managed.test", operations: [operation])
        let service = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: Build21NoopE6Writer()), journal: journal)
        let receipt = try await service.update(packageIdentifier: "im.managed.test", plan: plan)
        let committed = try await journal.load(journalID: jobID.rawValue)
        XCTAssertEqual(committed?.state, .inventoryCommitPending)
        try await service.rollback(receipt, packageIdentifier: "im.managed.test")
        let rolledBack = try await journal.load(journalID: jobID.rawValue)
        XCTAssertEqual(rolledBack?.state, .rolledBack)
        let unfinished = try await journal.loadUnfinished()
        XCTAssertTrue(unfinished.isEmpty)
    }

    func testBuild22ReconciliationRequiredRemainsUnfinished() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        var entry = E6LifecycleJournalEntry(packageIdentifier: "com.example.plugin", operation: .update)
        entry.state = .reconciliationRequired
        try await store.save(entry)
        let unfinished = try await store.loadUnfinished()
        XCTAssertEqual(unfinished.map(\.journalID), [entry.journalID])
    }

    func testBuild22CorruptJournalIsNotSilentlyDiscarded() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: root) }
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        try Data("not-a-plist".utf8).write(to: root.appendingPathComponent("broken.plist"))
        let store = PropertyListE6LifecycleJournalStore(root: root)
        do {
            _ = try await store.loadUnfinished()
            XCTFail("Corrupt recovery records must be surfaced")
        } catch let error as JournalStoreError {
            guard case .corruptRecord = error else { return XCTFail("Unexpected error: \(error)") }
        }
    }
}
