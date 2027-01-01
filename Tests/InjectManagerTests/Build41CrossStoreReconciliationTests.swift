import XCTest
@testable import InjectManager

private struct FixedManagedFileEvidence: ManagedDeploymentFileEvidenceProviding {
    let hashes: [String: String]
    func sha256ByDestination(paths: [String]) async throws -> [String: String] { hashes }
}

final class Build41CrossStoreReconciliationTests: XCTestCase {
    private let packageID = "im.managed.recovery-fixture"
    private let path = "/var/mobile/Library/InjectManager/fixture.dylib"
    private let oldHash = String(repeating: "a", count: 64)
    private let newHash = String(repeating: "b", count: 64)
    private let transaction = "12345678-1234-1234-1234-123456789012"

    private func fixture(files: [String: String], inventoryIsNew: Bool, duplicateInventoryPath: Bool = false) async throws -> CrossStoreReconciliationReport {
        let deployment = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: "/backup/fixture",
                previousSHA256: oldHash, installedSHA256: newHash)])
        let oldTransaction = "87654321-4321-4321-4321-210987654321"
        let oldDeployment = E6DeploymentReceipt(transactionID: oldTransaction, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: nil,
                previousSHA256: nil, installedSHA256: oldHash)])
        let operation = E6FileOperation(absoluteVerifiedDestination: path, artifactReference: "staged/plugin.dylib",
            expectedSHA256: newHash, operationKind: .replaceExisting, expectedCurrentSHA256: oldHash)
        let plan = E6DeploymentPlan(jobID: InstallJobID(transaction), packageIdentity: packageID, operations: [operation])
        let journal = E6LifecycleJournalEntry(journalID: transaction, packageIdentifier: packageID,
            operation: .update, state: .reconciliationRequired, deploymentReceipt: deployment, deploymentPlan: plan)
        let manifestID = inventoryIsNew ? "manifest-new" : "manifest-old"
        let receiptID = inventoryIsNew ? "receipt-new" : "receipt-old"
        let package = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Fixture",
            inputFormat: .dylib, manifestIdentifier: manifestID, receiptIdentifier: receiptID,
            pluginIdentifiers: ["plugin.fixture"])
        let manifest = ManagedPackageManifest(manifestIdentifier: manifestID, managedPackageIdentifier: packageID,
            inputFormat: .dylib, pluginIdentifiers: ["plugin.fixture"], components: [
                ManagedPackageManifestComponent(pluginIdentifier: "plugin.fixture", sourceRelativePath: "fixture.dylib",
                    destinationPath: path, componentKind: "dylib", sha256: inventoryIsNew ? newHash : oldHash)
            ])
        let storedDeployment = inventoryIsNew ? deployment : oldDeployment
        let inventoryDeployment = duplicateInventoryPath
            ? E6DeploymentReceipt(transactionID: storedDeployment.transactionID, completedOperationCount: 2,
                artifacts: storedDeployment.artifacts + storedDeployment.artifacts)
            : storedDeployment
        let receipt = ManagedInstallReceipt(receiptIdentifier: receiptID, manifestIdentifier: manifestID,
            transactionIdentifier: inventoryIsNew ? transaction : oldTransaction,
            verifiedArtifactSHA256: [path: inventoryIsNew ? newHash : oldHash], isDeploymentVerified: true,
            deploymentReceipt: inventoryDeployment)
        return try await CrossStoreReconciliationVerifier(files: FixedManagedFileEvidence(hashes: files))
            .verify(journal: journal, package: package, manifest: manifest, inventoryReceipt: receipt)
    }

    func testE6AndE8BothContainNewVersion() async throws {
        let report = try await fixture(files: [path: newHash], inventoryIsNew: true)
        XCTAssertEqual(report.outcome, .committedConsistent)
    }

    func testFilesystemNewButInventoryOldIsNotAutoResolved() async throws {
        let report = try await fixture(files: [path: newHash], inventoryIsNew: false)
        XCTAssertEqual(report.outcome, .filesystemMatchesNewButInventoryDoesNot)
    }

    func testInventoryNewButFilesystemOldIsNotAutoResolved() async throws {
        let report = try await fixture(files: [path: oldHash], inventoryIsNew: true)
        XCTAssertEqual(report.outcome, .inventoryMatchesNewButFilesystemDoesNot)
    }

    func testBothStoresRemainAtOldVersion() async throws {
        let report = try await fixture(files: [path: oldHash], inventoryIsNew: false)
        XCTAssertEqual(report.outcome, .preCommitConsistent)
    }

    func testMissingFileEvidenceRequiresManualReconciliation() async throws {
        let report = try await fixture(files: [:], inventoryIsNew: true)
        XCTAssertEqual(report.outcome, .mixedOrMissingFilesystemEvidence)
    }

    func testDuplicatePersistedReceiptPathsFailClosedWithoutCrashing() async throws {
        let report = try await fixture(files: [path: newHash], inventoryIsNew: true, duplicateInventoryPath: true)
        XCTAssertEqual(report.outcome, .identityOrReceiptMismatch)
    }

    func testInterruptedInstallWithCompleteE6E8AndFilesIsCommitted() async throws {
        let deployment = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: nil,
                previousSHA256: nil, installedSHA256: newHash)])
        let operation = E6FileOperation(absoluteVerifiedDestination: path, artifactReference: "staged/fixture.dylib",
            expectedSHA256: newHash, operationKind: .install)
        let plan = E6DeploymentPlan(jobID: InstallJobID(transaction), packageIdentity: packageID, operations: [operation])
        let journal = E6LifecycleJournalEntry(journalID: transaction, packageIdentifier: packageID,
            operation: .install, state: .reconciliationRequired, deploymentReceipt: deployment, deploymentPlan: plan)
        let package = ManagedPackageRecord(managedPackageIdentifier: packageID, displayName: "Fixture",
            inputFormat: .dylib, manifestIdentifier: "manifest-install", receiptIdentifier: "receipt-install",
            pluginIdentifiers: ["plugin.fixture"])
        let manifest = ManagedPackageManifest(manifestIdentifier: "manifest-install", managedPackageIdentifier: packageID,
            inputFormat: .dylib, pluginIdentifiers: ["plugin.fixture"], components: [
                ManagedPackageManifestComponent(pluginIdentifier: "plugin.fixture", sourceRelativePath: "fixture.dylib",
                    destinationPath: path, componentKind: "dylib", sha256: newHash)])
        let receipt = ManagedInstallReceipt(receiptIdentifier: "receipt-install", manifestIdentifier: "manifest-install",
            transactionIdentifier: transaction, verifiedArtifactSHA256: [path: newHash], isDeploymentVerified: true,
            deploymentReceipt: deployment, identitySnapshotSHA256: ManagedPluginIdentityDigest.sha256([]))
        let report = try await CrossStoreReconciliationVerifier(files: FixedManagedFileEvidence(hashes: [path: newHash]))
            .verifyInstall(journal: journal, package: package, manifest: manifest, inventoryReceipt: receipt)
        XCTAssertEqual(report.outcome, .committedConsistent)
    }

    func testInterruptedUninstallWithRestoredFilesAndNoManagedIdentityIsCommitted() async throws {
        let installed = E6DeploymentReceipt(transactionID: transaction, completedOperationCount: 1,
            artifacts: [E6DeploymentArtifactReceipt(destinationPath: path, backupPath: "/backup/fixture",
                previousSHA256: oldHash, installedSHA256: newHash)])
        let checkpoint = E6FileOperationCheckpoint(index: 0,
            operation: E6FileOperation(absoluteVerifiedDestination: path, artifactReference: "installed-receipt:0",
                expectedSHA256: newHash, operationKind: .replaceExisting, expectedCurrentSHA256: newHash),
            state: .completed, backupPath: "/backup/fixture", previousSHA256: oldHash)
        let journal = E6LifecycleJournalEntry(journalID: "87654321-1234-1234-1234-210987654321",
            packageIdentifier: packageID, operation: .uninstall, state: .reconciliationRequired,
            deploymentReceipt: installed, fileCheckpoints: [checkpoint])
        let report = try await CrossStoreReconciliationVerifier(files: FixedManagedFileEvidence(hashes: [path: oldHash]))
            .verifyUninstall(journal: journal, package: nil, manifest: nil, inventoryReceipt: nil)
        XCTAssertEqual(report.outcome, .committedConsistent)
    }

}
