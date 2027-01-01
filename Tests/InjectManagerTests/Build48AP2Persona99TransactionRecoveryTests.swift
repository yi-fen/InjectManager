import XCTest
@testable import InjectManager

final class Build48AP2Persona99TransactionRecoveryTests: XCTestCase {
    func testDurableLifecycleJournalRoundTripsAndEnumeratesUnfinished() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-journal-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        var entry = E6LifecycleJournalEntry(journalID: "txn-001", packageIdentifier: "com.example.plugin", operation: .install)
        try await store.save(entry)
        entry.state = .executing
        entry.updatedAt = Date()
        try await store.save(entry)
        let loaded = try await store.load(journalID: "txn-001")
        XCTAssertEqual(loaded, entry)
        let attributes = try FileManager.default.attributesOfItem(atPath: root.appendingPathComponent("txn-001.plist").path)
        XCTAssertEqual((attributes[.posixPermissions] as? NSNumber)?.intValue, 0o600)
        let directoryAttributes = try FileManager.default.attributesOfItem(atPath: root.path)
        XCTAssertEqual((directoryAttributes[.posixPermissions] as? NSNumber)?.intValue, 0o700)
        let unfinished = try await store.loadUnfinished()
        XCTAssertEqual(unfinished.map(\.journalID), ["txn-001"])
    }

    func testDurableJournalRejectsSymlinkedRecord() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-journal-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = PropertyListE6LifecycleJournalStore(root: root)
        try await store.save(E6LifecycleJournalEntry(journalID: "txn-002", packageIdentifier: "com.example.plugin", operation: .install))
        let record = root.appendingPathComponent("txn-002.plist")
        let outside = FileManager.default.temporaryDirectory.appendingPathComponent("im-outside-\(UUID().uuidString)")
        try Data("outside".utf8).write(to: outside)
        try FileManager.default.removeItem(at: record)
        try FileManager.default.createSymbolicLink(at: record, withDestinationURL: outside)
        do {
            _ = try await store.load(journalID: "txn-002")
            XCTFail("symlink journal record must be rejected")
        } catch { XCTAssertNotNil(error) }
    }

    func testMissingJournalDirectoryIsAnEmptyJournal() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-journal-missing-\(UUID().uuidString)", isDirectory: true)
        let store = PropertyListE6LifecycleJournalStore(root: root)
        let unfinished = try await store.loadUnfinished()
        let missing = try await store.load(journalID: "not-created")
        XCTAssertTrue(unfinished.isEmpty)
        XCTAssertNil(missing)
    }

    func testRecoveryPlannerRecognizesFullyAppliedUpdateWithBackups() {
        let evidence = [
            Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib", expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: String(repeating: "b", count: 64), observedDestinationSHA256: String(repeating: "a", count: 64), observedBackupSHA256: String(repeating: "b", count: 64), observedBackupPath: "/Backup/A.dylib"),
            Persona99FileRecoveryEvidence(index: 1, destinationPath: "/Library/A.plist", expectedNewSHA256: String(repeating: "c", count: 64), expectedPreviousSHA256: String(repeating: "d", count: 64), observedDestinationSHA256: String(repeating: "c", count: 64), observedBackupSHA256: String(repeating: "d", count: 64), observedBackupPath: "/Backup/A.plist")
        ]
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: .executing, evidence: evidence)
        XCTAssertEqual(assessment.outcome, .rollbackAvailable)
        XCTAssertEqual(assessment.decisions.map(\.action), [.restoreBackup, .restoreBackup])
        XCTAssertFalse(assessment.isSafeForAutomaticMutation)
    }

    func testRecoveryPlannerRecognizesMixedPartialInstallAndReplacement() {
        let evidence = [
            Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib", expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: String(repeating: "b", count: 64), observedDestinationSHA256: String(repeating: "b", count: 64), observedBackupSHA256: String(repeating: "b", count: 64), observedBackupPath: "/Backup/A.dylib"),
            Persona99FileRecoveryEvidence(index: 1, destinationPath: "/Library/B.dylib", expectedNewSHA256: String(repeating: "c", count: 64), expectedPreviousSHA256: nil, observedDestinationSHA256: String(repeating: "c", count: 64), observedBackupSHA256: nil)
        ]
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: .executing, evidence: evidence)
        XCTAssertEqual(assessment.outcome, .rollbackAvailable)
        XCTAssertEqual(assessment.decisions.map(\.action), [.alreadyAtOriginal, .removeInstalledFile])
    }

    func testRecoveryPlannerRecognizesEntireTransactionStillAtOriginalState() {
        let evidence = [
            Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib", expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: String(repeating: "b", count: 64), observedDestinationSHA256: String(repeating: "b", count: 64), observedBackupSHA256: nil),
            Persona99FileRecoveryEvidence(index: 1, destinationPath: "/Library/B.dylib", expectedNewSHA256: String(repeating: "c", count: 64), expectedPreviousSHA256: nil, observedDestinationSHA256: nil, observedBackupSHA256: nil)
        ]
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: .executing, evidence: evidence)
        XCTAssertEqual(assessment.outcome, .preCommitConsistent)
        XCTAssertEqual(assessment.decisions.map(\.action), [.alreadyAtOriginal, .alreadyAtOriginal])
    }

    func testRecoveryPlannerRefusesExternalModificationOrMissingBackup() {
        let evidence = [Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib",
            expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: String(repeating: "b", count: 64),
            observedDestinationSHA256: String(repeating: "e", count: 64), observedBackupSHA256: String(repeating: "b", count: 64), observedBackupPath: "/Backup/A.dylib")]
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: .executing, evidence: evidence)
        XCTAssertEqual(assessment.outcome, .manualReconciliation)
        XCTAssertEqual(assessment.decisions.first?.action, .manualReconciliation)
    }

    func testCommittedTransactionRequiresEveryDestinationToMatchNewDigest() {
        let evidence = [Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib",
            expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: nil,
            observedDestinationSHA256: String(repeating: "a", count: 64), observedBackupSHA256: nil)]
        XCTAssertEqual(Persona99TransactionRecoveryPlanner.assess(state: .committed, evidence: evidence).outcome, .committedConsistent)
        let changed = [Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib",
            expectedNewSHA256: String(repeating: "a", count: 64), expectedPreviousSHA256: nil,
            observedDestinationSHA256: String(repeating: "f", count: 64), observedBackupSHA256: nil)]
        XCTAssertEqual(Persona99TransactionRecoveryPlanner.assess(state: .committed, evidence: changed).outcome, .manualReconciliation)
    }
}
