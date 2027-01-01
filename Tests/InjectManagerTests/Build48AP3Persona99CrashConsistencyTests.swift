import XCTest
#if os(Linux)
import Glibc
#endif
@testable import InjectManager

final class Build48AP3Persona99CrashConsistencyTests: XCTestCase {
    func testDurableAtomicWriteFaultBeforeRenamePreservesPreviousRecord() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p3-before-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("journal.plist")
        try Data("old-record".utf8).write(to: target)

        XCTAssertThrowsError(try DurablePOSIXFile.writeAtomically(Data("new-record".utf8), to: target) { stage in
            if stage == .beforeRename { throw InjectedFailure.crashBoundary(stage.rawValue) }
        })
        XCTAssertEqual(try Data(contentsOf: target), Data("old-record".utf8))
        XCTAssertEqual(try DurablePOSIXFile.listRegularFiles(in: root, suffix: ".plist"), ["journal.plist"])
    }

    func testDurableAtomicWriteFaultAfterRenameExposesWholeNewRecordNotPartialBytes() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p3-after-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("journal.plist")
        try Data("old-record".utf8).write(to: target)
        let replacement = Data(repeating: 0x5a, count: 256 * 1024)

        XCTAssertThrowsError(try DurablePOSIXFile.writeAtomically(replacement, to: target) { stage in
            if stage == .afterRename { throw InjectedFailure.crashBoundary(stage.rawValue) }
        })
        XCTAssertEqual(try Data(contentsOf: target), replacement)
        XCTAssertEqual(try SHA256Digest.fileHex(at: target).digest, SHA256Digest.hex(replacement))
    }

    func testMultiFileTransactionFailureAfterLastMutationRollsBackInReverseOrder() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p3-multifile-\(UUID().uuidString)", isDirectory: true)
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        let destinationRoot = root.appendingPathComponent("dest", isDirectory: true)
        let backupRoot = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destinationRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let oldA = Data("old-A".utf8), newA = Data("new-A".utf8), newB = Data("new-B".utf8)
        let destinationA = destinationRoot.appendingPathComponent("A.dylib")
        let destinationB = destinationRoot.appendingPathComponent("B.dylib")
        try oldA.write(to: destinationA)
        try newA.write(to: artifactRoot.appendingPathComponent("new-A"))
        try newB.write(to: artifactRoot.appendingPathComponent("new-B"))

        let executor = TestFileMutationExecutor()
        let adapter = Persona99E6SystemWriteAdapter(destinationRoots: [destinationRoot],
            artifactRoots: [artifactRoot], backupRoot: backupRoot, executor: executor)
        let plan = E6DeploymentPlan(jobID: .init("p3-crash-test-001"), packageIdentity: "com.example.p3", operations: [
            .init(absoluteVerifiedDestination: destinationA.path, artifactReference: artifactRoot.appendingPathComponent("new-A").path,
                  expectedSHA256: SHA256Digest.hex(newA), operationKind: .replaceExisting,
                  expectedCurrentSHA256: SHA256Digest.hex(oldA)),
            .init(absoluteVerifiedDestination: destinationB.path, artifactReference: artifactRoot.appendingPathComponent("new-B").path,
                  expectedSHA256: SHA256Digest.hex(newB), operationKind: .install)
        ])

        do {
            _ = try await adapter.execute(plan) { progress in
                if progress.index == 1 && progress.state == .completed {
                    throw InjectedFailure.crashBoundary("after-second-file-completed-before-transaction-receipt")
                }
            }
            XCTFail("injected interruption must fail the transaction")
        } catch is InjectedFailure {
            // Expected fault boundary: both writes happened, but the transaction receipt was not returned.
        }

        XCTAssertEqual(try Data(contentsOf: destinationA), oldA)
        XCTAssertFalse(FileManager.default.fileExists(atPath: destinationB.path))
        let backupFiles = (try? FileManager.default.contentsOfDirectory(atPath: backupRoot.appendingPathComponent("p3-crash-test-001").path)) ?? []
        XCTAssertEqual(backupFiles.count, 1, "the durable pre-image must remain available for postmortem evidence")
    }


    #if os(Linux)
    func testAbruptChildExitBeforeRenameLeavesOldJournalVisible() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p3-kill-before-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("record.plist")
        try Data("old".utf8).write(to: target)
        let pid = fork()
        XCTAssertGreaterThanOrEqual(pid, 0)
        if pid == 0 {
            try? DurablePOSIXFile.writeAtomically(Data("new-complete".utf8), to: target) { stage in
                if stage == .contentsSynchronized { Glibc._exit(71) }
            }
            Glibc._exit(72)
        }
        var status: Int32 = 0
        XCTAssertEqual(waitpid(pid, &status, 0), pid)
        XCTAssertEqual((status >> 8) & 0xff, 71)
        XCTAssertEqual(try Data(contentsOf: target), Data("old".utf8))
    }

    func testAbruptChildExitAfterRenameLeavesWholeReplacementVisible() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p3-kill-after-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("record.plist")
        try Data("old".utf8).write(to: target)
        let replacement = Data(repeating: 0x6b, count: 128 * 1024)
        let pid = fork()
        XCTAssertGreaterThanOrEqual(pid, 0)
        if pid == 0 {
            try? DurablePOSIXFile.writeAtomically(replacement, to: target) { stage in
                if stage == .afterRename { Glibc._exit(73) }
            }
            Glibc._exit(74)
        }
        var status: Int32 = 0
        XCTAssertEqual(waitpid(pid, &status, 0), pid)
        XCTAssertEqual((status >> 8) & 0xff, 73)
        XCTAssertEqual(try Data(contentsOf: target), replacement)
    }
    #endif

    func testRecoveryPlannerRequiresManualReconciliationForThirdPartyBytesAfterInterruption() {
        let evidence = [
            Persona99FileRecoveryEvidence(index: 0, destinationPath: "/Library/A.dylib",
                expectedNewSHA256: String(repeating: "a", count: 64),
                expectedPreviousSHA256: String(repeating: "b", count: 64),
                observedDestinationSHA256: String(repeating: "c", count: 64),
                observedBackupSHA256: String(repeating: "b", count: 64), observedBackupPath: "/private/txn/A.bak")
        ]
        let assessment = Persona99TransactionRecoveryPlanner.assess(state: .executing, evidence: evidence)
        XCTAssertEqual(assessment.outcome, .manualReconciliation)
        XCTAssertFalse(assessment.isSafeForAutomaticMutation)
    }
}

private enum InjectedFailure: Error {
    case crashBoundary(String)
}

private struct TestFileMutationExecutor: JailbreakFileMutationExecuting {
    func directoryExists(_ url: URL) throws -> Bool {
        var isDirectory: ObjCBool = false
        return FileManager.default.fileExists(atPath: url.path, isDirectory: &isDirectory) && isDirectory.boolValue
    }
    func itemExists(_ url: URL) throws -> Bool { FileManager.default.fileExists(atPath: url.path) }
    func isSymbolicLink(_ url: URL) throws -> Bool {
        let values = try url.resourceValues(forKeys: [.isSymbolicLinkKey])
        return values.isSymbolicLink ?? false
    }
    func install(_ data: Data, at destination: URL, expectedSHA256: String) throws {
        guard SHA256Digest.hex(data) == expectedSHA256 else { throw InjectedFailure.crashBoundary("install-digest") }
        try data.write(to: destination, options: .atomic)
    }
    func readData(at url: URL) throws -> Data { try Data(contentsOf: url) }
    func replace(_ data: Data, at destination: URL, expectedCurrentSHA256: String, expectedNewSHA256: String) throws {
        let current = try Data(contentsOf: destination)
        guard SHA256Digest.hex(current) == expectedCurrentSHA256,
              SHA256Digest.hex(data) == expectedNewSHA256 else { throw InjectedFailure.crashBoundary("replace-cas") }
        try data.write(to: destination, options: .atomic)
    }
    func removeIfMatches(_ url: URL, expectedSHA256: String) throws {
        let current = try Data(contentsOf: url)
        guard SHA256Digest.hex(current) == expectedSHA256 else { throw InjectedFailure.crashBoundary("remove-cas") }
        try FileManager.default.removeItem(at: url)
    }
}
