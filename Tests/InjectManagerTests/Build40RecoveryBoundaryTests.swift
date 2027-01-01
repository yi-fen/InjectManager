import XCTest
@testable import InjectManager

final class Build40RecoveryBoundaryTests: XCTestCase {
    func testInventoryCommitPendingJournalRemainsRecoverable() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        let entry = E6LifecycleJournalEntry(journalID: UUID().uuidString, packageIdentifier: "im.managed.test",
            operation: .update, state: .inventoryCommitPending)
        try await store.save(entry)
        let pending = try await store.loadUnfinished()
        XCTAssertEqual(pending.map(\.journalID), [entry.journalID])
        let restored = try await store.load(journalID: entry.journalID)
        XCTAssertEqual(restored?.state, .inventoryCommitPending)
    }

    func testFailedInstallJobIsNotOfferedAsAutomaticRecoveryCandidate() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        var failed = InstallJob(operation: .install)
        try await repository.insert(failed)
        failed = try InstallJobReducer.reduce(failed, event: .failed(code: "TEST_FAILURE"))
        try await repository.update(failed, expectedRevision: 0)
        let recoverable = try await repository.unfinishedJobs()
        XCTAssertTrue(recoverable.isEmpty)
    }
}
