import XCTest
@testable import InjectManager

final class Build105ManagedUninstallRecoveryTests: XCTestCase {
    func testSuccessfulIncrementalUninstallPreservesCompletedCheckpoints() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let receipt = makeReceipt()
        let writer = Build105RollbackWriter(receipt: receipt)
        let service = E6ManagedPackageLifecycleService(
            deployment: E6PackageDeploymentService(writer: writer), journal: journal)

        try await service.uninstall(packageIdentifier: "im.managed.build104", installedReceipt: receipt,
            jobID: InstallJobID("10400000-0000-0000-0000-000000000001"))

        let entry = try await journal.load(journalID: "10400000-0000-0000-0000-000000000001")
        XCTAssertEqual(entry?.state, .inventoryCommitPending)
        XCTAssertEqual(entry?.fileCheckpoints?.count, 2)
        XCTAssertTrue(entry?.fileCheckpoints?.allSatisfy { $0.state == .completed } == true)
    }

    func testInterruptedIncrementalUninstallRetainsCompletedAndPendingCheckpoints() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let receipt = makeReceipt()
        // Rollback order is reversed: index 1 completes, then index 0 persists started and fails.
        let writer = Build105RollbackWriter(receipt: receipt, failAfterStartedIndex: 0)
        let service = E6ManagedPackageLifecycleService(
            deployment: E6PackageDeploymentService(writer: writer), journal: journal)

        do {
            try await service.uninstall(packageIdentifier: "im.managed.build104", installedReceipt: receipt,
                jobID: InstallJobID("10400000-0000-0000-0000-000000000002"))
            XCTFail("Expected injected rollback interruption")
        } catch { }

        let entry = try await journal.load(journalID: "10400000-0000-0000-0000-000000000002")
        XCTAssertEqual(entry?.state, .rollbackRequired)
        let checkpoints = entry?.fileCheckpoints ?? []
        XCTAssertEqual(checkpoints.first(where: { $0.index == 1 })?.state, .completed)
        XCTAssertEqual(checkpoints.first(where: { $0.index == 0 })?.state, .needsReconciliation)
    }

    private func makeReceipt() -> E6DeploymentReceipt {
        let hashOld = String(repeating: "a", count: 64)
        let hashNew = String(repeating: "b", count: 64)
        return E6DeploymentReceipt(transactionID: "10400000-0000-0000-0000-000000000099",
            completedOperationCount: 2, artifacts: [
                E6DeploymentArtifactReceipt(destinationPath: "/tmp/build104-a.dylib", backupPath: "/tmp/backup-a",
                    previousSHA256: hashOld, installedSHA256: hashNew),
                E6DeploymentArtifactReceipt(destinationPath: "/tmp/build104-b.dylib", backupPath: "/tmp/backup-b",
                    previousSHA256: hashOld, installedSHA256: hashNew)
            ])
    }
}

private struct Build105RollbackWriter: E6SystemWritePort, E6DeploymentRollbackPort,
    E6IncrementalDeploymentRollbackPort, Sendable {
    let receipt: E6DeploymentReceipt
    var failAfterStartedIndex: Int? = nil

    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        throw SystemWriteAdapterError.unavailable("This test writer only supports rollback.")
    }

    func rollback(_ receipt: E6DeploymentReceipt) throws { }

    func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        for (index, artifact) in receipt.artifacts.enumerated().reversed() {
            try await onProgress(E6RollbackProgress(index: index, state: .started, artifact: artifact))
            if failAfterStartedIndex == index {
                throw SystemWriteAdapterError.unavailable("Injected crash after durable started checkpoint.")
            }
            try await onProgress(E6RollbackProgress(index: index, state: .completed, artifact: artifact))
        }
    }
}

private struct Build105FixedFileEvidence: ManagedDeploymentFileEvidenceProviding {
    let values: [String: String]
    func sha256ByDestination(paths: [String]) async throws -> [String: String] { values }
}

extension Build105ManagedUninstallRecoveryTests {
    func testInstallRecoveryRecognizesFullyDeployedFilesWithDurableRegistrationIntent() async throws {
        let path = "/var/mobile/Library/InjectManager/build104-fixture.dylib"
        let hash = String(repeating: "c", count: 64)
        let jobID = "10400000-0000-0000-0000-000000000003"
        let packageID = "im.managed.build104-recovery"
        let manifestID = "build104-manifest"
        let receiptID = "build104-receipt"
        let operation = E6FileOperation(absoluteVerifiedDestination: path, artifactReference: "staged/fixture.dylib",
            expectedSHA256: hash, operationKind: .install)
        let plan = E6DeploymentPlan(jobID: InstallJobID(jobID), packageIdentity: packageID, operations: [operation])
        let deploymentReceipt = E6DeploymentReceipt(transactionID: jobID, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: nil,
                previousSHA256: nil, installedSHA256: hash)])
        let descriptorHash = ManagedPluginIdentityDigest.sha256([])
        let managedReceipt = ManagedInstallReceipt(receiptIdentifier: receiptID, manifestIdentifier: manifestID,
            transactionIdentifier: jobID, verifiedArtifactSHA256: [path: hash], isDeploymentVerified: true,
            deploymentReceipt: deploymentReceipt, identitySnapshotSHA256: descriptorHash)
        let manifest = ManagedPackageManifest(manifestIdentifier: manifestID, managedPackageIdentifier: packageID,
            inputFormat: .dylib, pluginIdentifiers: ["plugin.build104"], components: [
                ManagedPackageManifestComponent(pluginIdentifier: "plugin.build104", sourceRelativePath: "fixture.dylib",
                    destinationPath: path, componentKind: "dylib", sha256: hash)
            ])
        let record = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Build104 fixture",
            inputFormat: .dylib, manifestIdentifier: manifestID, receiptIdentifier: receiptID,
            pluginIdentifiers: ["plugin.build104"])
        let journal = E6LifecycleJournalEntry(journalID: jobID, packageIdentifier: packageID, operation: .install,
            state: .reconciliationRequired, deploymentReceipt: deploymentReceipt, deploymentPlan: plan,
            managedPackageRecord: record, managedPackageManifest: manifest, managedInstallReceipt: managedReceipt)

        let report = try await CrossStoreReconciliationVerifier(files: Build105FixedFileEvidence(values: [path: hash]))
            .verifyInstall(journal: journal, package: nil, manifest: nil, inventoryReceipt: nil)
        XCTAssertEqual(report.outcome, .filesystemMatchesNewButIdentityAbsent)
    }

    func testUninstallRecoveryRecognizesRestoredFilesWithIdentityAwaitingRemoval() async throws {
        let path = "/var/mobile/Library/InjectManager/build104-uninstall-fixture.dylib"
        let oldHash = String(repeating: "a", count: 64)
        let newHash = String(repeating: "b", count: 64)
        let packageID = "im.managed.build104-uninstall"
        let transaction = "10400000-0000-0000-0000-000000000004"
        let manifestID = "build104-uninstall-manifest"
        let receiptID = "build104-uninstall-receipt"
        let deploymentReceipt = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: "/backup/build104-fixture",
                previousSHA256: oldHash, installedSHA256: newHash)])
        let manifest = ManagedPackageManifest(manifestIdentifier: manifestID, managedPackageIdentifier: packageID,
            inputFormat: .dylib, pluginIdentifiers: ["plugin.build104"], components: [
                ManagedPackageManifestComponent(pluginIdentifier: "plugin.build104", sourceRelativePath: "fixture.dylib",
                    destinationPath: path, componentKind: "dylib", sha256: newHash)
            ])
        let record = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Build104 fixture",
            inputFormat: .dylib, manifestIdentifier: manifestID, receiptIdentifier: receiptID,
            pluginIdentifiers: ["plugin.build104"], state: .needsReconciliation)
        let installReceipt = ManagedInstallReceipt(receiptIdentifier: receiptID, manifestIdentifier: manifestID,
            transactionIdentifier: transaction, verifiedArtifactSHA256: [path: newHash], isDeploymentVerified: true,
            deploymentReceipt: deploymentReceipt, identitySnapshotSHA256: ManagedPluginIdentityDigest.sha256([]))
        let checkpoint = E6FileOperationCheckpoint(index: 0,
            operation: E6FileOperation(absoluteVerifiedDestination: path, artifactReference: "installed-receipt:0",
                expectedSHA256: newHash, operationKind: .replaceExisting, expectedCurrentSHA256: newHash),
            state: .completed, backupPath: "/backup/build104-fixture", previousSHA256: oldHash)
        let journal = E6LifecycleJournalEntry(journalID: "10400000-0000-0000-0000-000000000005",
            packageIdentifier: packageID, operation: .uninstall, state: .reconciliationRequired,
            deploymentReceipt: deploymentReceipt, fileCheckpoints: [checkpoint])

        let report = try await CrossStoreReconciliationVerifier(files: Build105FixedFileEvidence(values: [path: oldHash]))
            .verifyUninstall(journal: journal, package: record, manifest: manifest, inventoryReceipt: installReceipt)
        XCTAssertEqual(report.outcome, .filesystemRestoredButIdentityPresent)
    }
}

extension Build105ManagedUninstallRecoveryTests {
    func testExplicitResumeCompletesOnlyPendingUninstallCheckpoints() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let journal = PropertyListE6LifecycleJournalStore(root: root)
        let receipt = makeReceipt()
        let checkpoints = receipt.artifacts.enumerated().map { index, artifact in
            E6FileOperationCheckpoint(index: index,
                operation: E6FileOperation(absoluteVerifiedDestination: artifact.destinationPath,
                    artifactReference: "installed-receipt:\(receipt.transactionID):\(index)",
                    expectedSHA256: artifact.installedSHA256, operationKind: .replaceExisting,
                    expectedCurrentSHA256: artifact.installedSHA256),
                state: index == 1 ? .completed : .needsReconciliation,
                backupPath: artifact.backupPath, previousSHA256: artifact.previousSHA256)
        }
        let entry = E6LifecycleJournalEntry(journalID: "10400000-0000-0000-0000-000000000006",
            packageIdentifier: "im.managed.build104", operation: .uninstall, state: .rollbackRequired,
            deploymentReceipt: receipt, fileCheckpoints: checkpoints)
        try await journal.save(entry)
        let writer = Build105ResumeRollbackWriter()
        let service = E6ManagedPackageLifecycleService(deployment: E6PackageDeploymentService(writer: writer), journal: journal)

        try await service.resumeUninstallRollback(journalID: entry.journalID, packageIdentifier: entry.packageIdentifier)

        let saved = try await journal.load(journalID: entry.journalID)
        XCTAssertEqual(saved?.state, .inventoryCommitPending)
        XCTAssertTrue(saved?.fileCheckpoints?.allSatisfy { $0.state == .completed } == true)
        XCTAssertEqual(writer.startedIndices, [1, 0])
    }
}

private final class Build105ResumeRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var values: [Int] = []
    func append(_ value: Int) { lock.lock(); values.append(value); lock.unlock() }
    var snapshot: [Int] { lock.lock(); defer { lock.unlock() }; return values }
}

private struct Build105ResumeRollbackWriter: E6SystemWritePort, E6DeploymentRollbackPort,
    E6IncrementalDeploymentRollbackPort, Sendable {
    private let recorder = Build105ResumeRecorder()
    var startedIndices: [Int] { recorder.snapshot }
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        throw SystemWriteAdapterError.unavailable("Rollback-only test writer.")
    }
    func rollback(_ receipt: E6DeploymentReceipt) throws { }
    func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        for (index, artifact) in receipt.artifacts.enumerated().reversed() {
            recorder.append(index)
            try await onProgress(.init(index: index, state: .started, artifact: artifact))
            try await onProgress(.init(index: index, state: .completed, artifact: artifact))
        }
    }
}

extension Build105ManagedUninstallRecoveryTests {
    func testVerifierRecognizesOnlyHashBoundPartialUninstallState() async throws {
        let paths = ["/var/mobile/Library/InjectManager/build105-a.dylib", "/var/mobile/Library/InjectManager/build105-b.dylib"]
        let oldHash = String(repeating: "a", count: 64)
        let newHash = String(repeating: "b", count: 64)
        let packageID = "im.managed.build105-partial"
        let transaction = "10500000-0000-0000-0000-000000000001"
        let manifestID = "build105-partial-manifest"
        let receiptID = "build105-partial-receipt"
        let deployment = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 2,
            artifacts: paths.map { E6DeploymentArtifactReceipt(destinationPath: $0,
                backupPath: "/backup/\($0.split(separator: "/").last!)", previousSHA256: oldHash, installedSHA256: newHash) })
        let manifest = ManagedPackageManifest(manifestIdentifier: manifestID, managedPackageIdentifier: packageID,
            inputFormat: .dylib, pluginIdentifiers: ["plugin.build105"], components: paths.map {
                ManagedPackageManifestComponent(pluginIdentifier: "plugin.build105", sourceRelativePath: String($0.split(separator: "/").last!),
                    destinationPath: $0, componentKind: "dylib", sha256: newHash)
            })
        let package = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Build105 partial fixture",
            inputFormat: .dylib, manifestIdentifier: manifestID, receiptIdentifier: receiptID,
            pluginIdentifiers: ["plugin.build105"], state: .installed)
        let inventoryReceipt = ManagedInstallReceipt(receiptIdentifier: receiptID, manifestIdentifier: manifestID,
            transactionIdentifier: transaction, verifiedArtifactSHA256: Dictionary(uniqueKeysWithValues: paths.map { ($0, newHash) }),
            isDeploymentVerified: true, deploymentReceipt: deployment,
            identitySnapshotSHA256: ManagedPluginIdentityDigest.sha256([]))
        let checkpoints = deployment.artifacts.enumerated().map { index, artifact in
            E6FileOperationCheckpoint(index: index,
                operation: E6FileOperation(absoluteVerifiedDestination: artifact.destinationPath,
                    artifactReference: "installed-receipt:\(index)", expectedSHA256: newHash,
                    operationKind: .replaceExisting, expectedCurrentSHA256: newHash),
                state: index == 0 ? .completed : .needsReconciliation,
                backupPath: artifact.backupPath, previousSHA256: oldHash)
        }
        let journal = E6LifecycleJournalEntry(journalID: "10500000-0000-0000-0000-000000000002",
            packageIdentifier: packageID, operation: .uninstall, state: .rollbackRequired,
            deploymentReceipt: deployment, fileCheckpoints: checkpoints)
        let verifier = CrossStoreReconciliationVerifier(files: Build105FixedFileEvidence(values: [paths[0]: oldHash, paths[1]: newHash]))

        let report = try await verifier.verifyUninstall(journal: journal, package: package,
            manifest: manifest, inventoryReceipt: inventoryReceipt)
        XCTAssertEqual(report.outcome, .partialUninstallRollback)
        XCTAssertTrue(report.mismatchedPaths.isEmpty)

        let tamperedVerifier = CrossStoreReconciliationVerifier(files: Build105FixedFileEvidence(
            values: [paths[0]: String(repeating: "d", count: 64), paths[1]: newHash]))
        let tampered = try await tamperedVerifier.verifyUninstall(journal: journal, package: package,
            manifest: manifest, inventoryReceipt: inventoryReceipt)
        XCTAssertEqual(tampered.outcome, .mixedOrMissingFilesystemEvidence)
        XCTAssertEqual(tampered.mismatchedPaths, [paths[0]])
    }
}
