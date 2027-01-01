import XCTest
import Foundation
import CSQLite
@testable import InjectManager

final class Build85StorageIsolationAndRecoveryTests: XCTestCase {
    func testE6DedicatedRepositoryContainsNoE8InventoryTablesOrLegacyMode() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let url = root.appendingPathComponent("E6ManagedPackageAuthority.sqlite")
        let repository = try SQLiteE6ManagedPackageRepository(databaseURL: url)
        let report = try await repository.integrityReport()
        XCTAssertEqual(report.integrity, ["ok"])
        XCTAssertTrue(report.foreignKeys.isEmpty)
        let tables = try tableNames(at: url)
        XCTAssertTrue(tables.contains("e6_managed_packages"))
        XCTAssertTrue(tables.contains("e6_managed_manifests"))
        XCTAssertTrue(tables.contains("e6_managed_receipts"))
        XCTAssertTrue(tables.contains("e6_managed_plugin_keys"))
        XCTAssertFalse(tables.contains(where: { $0.hasPrefix("inventory_") || $0.hasPrefix("e8_") }))
    }

    func testE8ProjectionDoesNotPersistE6ManifestReceiptOrIdentityEvidence() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "projection")
        let e6URL = root.appendingPathComponent("E6ManagedPackageAuthority.sqlite")
        let e8URL = root.appendingPathComponent("E8Inventory.sqlite")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: e6URL)
        let e8 = try SQLiteInventoryRepository(databaseURL: e8URL, managedPackageProjectionOnly: true)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8)
        try await coordinator.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)

        let authoritativeReceipt = try await e6.managedInstallReceipt(packageIdentifier: fixture.record.managedPackageIdentifier)
        let projectionReceipt = try await e8.managedInstallReceipt(packageIdentifier: fixture.record.managedPackageIdentifier)
        let projectionManifest = try await e8.managedManifest(packageIdentifier: fixture.record.managedPackageIdentifier)
        XCTAssertEqual(authoritativeReceipt?.receiptIdentifier, fixture.receipt.receiptIdentifier)
        XCTAssertNil(projectionReceipt)
        XCTAssertNil(projectionManifest)
        let e8Tables = try tableNames(at: e8URL)
        let forbiddenE6Tables: Set<String> = ["managed_install_receipts", "managed_install_receipt_artifacts",
            "managed_package_components", "managed_package_associated_bundles", "managed_plugin_identity_descriptors",
            "managed_plugin_version_evidence", "managed_plugin_dylib_evidence", "managed_plugin_plist_evidence", "managed_plugin_plist_targets"]
        XCTAssertTrue(e8Tables.isDisjoint(with: forbiddenE6Tables), "E8 schema still contains E6 authority tables: \(e8Tables.intersection(forbiddenE6Tables))")
        let projectedPackages = try await e8.managedPackages()
        XCTAssertEqual(projectedPackages.map(\.managedPackageIdentifier), [fixture.record.managedPackageIdentifier])
    }

    func testProjectionFailureCompensatesTentativeE6Authority() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "projection-fail")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let failingProjection = FaultingProjectionStore(failRegister: true)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: failingProjection)
        do {
            try await coordinator.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)
            XCTFail("Expected projection failure")
        } catch let error as E6E8ManagedPackageConsistencyError {
            guard case .projectionCommitFailed = error else { return XCTFail("Unexpected error: \(error)") }
        }
        let remainingAuthority = try await e6.managedPackages()
        XCTAssertTrue(remainingAuthority.isEmpty, "E6 tentative record survived successful compensation")
    }

    func testAuthoritySurvivesProjectionLossAndRebuildIsIdempotent() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "rebuild")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let e8 = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("E8.sqlite"), managedPackageProjectionOnly: true)
        try await e6.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8)
        try await coordinator.reconcileInventoryProjection()
        try await e8.removeManagedPackage(packageIdentifier: fixture.record.managedPackageIdentifier)
        let retainedReceipt = try await e6.managedInstallReceipt(packageIdentifier: fixture.record.managedPackageIdentifier)
        XCTAssertEqual(retainedReceipt?.receiptIdentifier, fixture.receipt.receiptIdentifier)
        try await coordinator.reconcileInventoryProjection()
        try await coordinator.reconcileInventoryProjection()
        let rebuiltPackages = try await e8.managedPackages()
        XCTAssertEqual(rebuiltPackages.map(\.managedPackageIdentifier), [fixture.record.managedPackageIdentifier])
    }


    func testAllDomainDatabasesRemainPhysicallySeparated() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let composition = try ApplicationCompositionRoot(databaseURL: root.appendingPathComponent("legacy-primary.sqlite"))
        _ = try await composition.recoverAtStartup()
        let e6 = try tableNames(at: root.appendingPathComponent("E6ManagedPackageAuthority.sqlite"))
        let e8 = try tableNames(at: root.appendingPathComponent("E8Inventory.sqlite"))
        let e2 = try tableNames(at: root.appendingPathComponent("E2Conversion.sqlite"))
        let e5 = try tableNames(at: root.appendingPathComponent("E5GeneratedPlist.sqlite"))
        let e9 = try tableNames(at: root.appendingPathComponent("E9Repository.sqlite"))
        let jobs = try tableNames(at: root.appendingPathComponent("E6InstallJobs.sqlite"))
        let e3 = try tableNames(at: root.appendingPathComponent("E3PluginAnalysis.sqlite"))
        let e4 = try tableNames(at: root.appendingPathComponent("E4ApplicationAnalysis.sqlite"))
        let bic = try tableNames(at: root.appendingPathComponent("BICSharedTechnical.sqlite"))
        let shared = try tableNames(at: root.appendingPathComponent("SharedBusinessData.sqlite"))
        XCTAssertTrue(e6.contains("e6_managed_packages")); XCTAssertTrue(e6.isDisjoint(with: e8.filter { $0.hasPrefix("inventory_") }))
        XCTAssertFalse(e6.contains("inventory_plugins")); XCTAssertFalse(e8.contains("e6_managed_receipts"))
        XCTAssertTrue(e2.contains("e2_evidence_records")); XCTAssertFalse(e2.contains("install_jobs"))
        XCTAssertTrue(e5.contains("generated_plist_records")); XCTAssertFalse(e5.contains("e9_repositories"))
        XCTAssertTrue(e9.contains("e9_repositories")); XCTAssertFalse(e9.contains("inventory_plugins"))
        XCTAssertTrue(jobs.contains("install_jobs")); XCTAssertFalse(jobs.contains("managed_packages"))
        XCTAssertTrue(e3.contains("business_analysis_records")); XCTAssertTrue(e4.contains("business_analysis_records"))
        XCTAssertNotEqual(root.appendingPathComponent("E3PluginAnalysis.sqlite"), root.appendingPathComponent("E4ApplicationAnalysis.sqlite"))
        XCTAssertTrue(bic.contains("bic_evidence_records")); XCTAssertFalse(bic.contains("inventory_plugins"))
        XCTAssertTrue(shared.contains("shared_business_records")); XCTAssertFalse(shared.contains("managed_packages"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("E7Environment.sqlite").path))
        XCTAssertFalse(FileManager.default.fileExists(atPath: root.appendingPathComponent("E1Input.sqlite").path))
    }

    func testE6CanonicalPayloadDigestRejectsTamperedRecord() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "tamper")
        let url = root.appendingPathComponent("E6.sqlite")
        let repository = try SQLiteE6ManagedPackageRepository(databaseURL: url)
        try await repository.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)
        var db: OpaquePointer?; XCTAssertEqual(sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READWRITE, nil), SQLITE_OK)
        XCTAssertEqual(sqlite3_exec(db, "UPDATE e6_managed_packages SET record_payload=x'00' WHERE package_id='im.managed.build85.tamper';", nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)
        do { _ = try await repository.managedPackages(); XCTFail("Tampered canonical record must fail closed") }
        catch { XCTAssertTrue(error is SQLiteE6ManagedPackageRepositoryError) }
    }


    func testE6RemovalTombstoneIsReplayedAfterPublicationWasMissed() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "tombstone")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let shared = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite"))
        let adapter = BusinessDataRepositoryPublisherAdapter(owner: .e6InstallationDeployment,
            publisher: BusinessDataDomainPublisher(owner: .e6InstallationDeployment, store: shared))
        let publisher = E6ManagedPackageSharedDataPublisher(repository: e6, adapter: adapter)
        try await e6.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)
        try await publisher.publishAll()
        try await e6.removeManagedPackage(packageIdentifier: fixture.record.managedPackageIdentifier)

        // Simulate a crash after E6 commits removal but before SharedBusinessData receives it.
        let restartedPublisher = E6ManagedPackageSharedDataPublisher(repository: e6, adapter: adapter)
        try await restartedPublisher.publishAll()
        let e9Reader = BusinessDataDomainReader(requester: .e9Repository,
            access: SharedBusinessDataAccessService(store: shared))
        let records = try await e9Reader.read(SharedBusinessDataQuery(requester: .e9Repository,
            owner: .e6InstallationDeployment, kind: .managedPackageIdentity,
            entityID: fixture.record.managedPackageIdentifier, limit: 1))
        XCTAssertEqual(records.count, 1)
        let tombstone = try JSONDecoder.businessDataDecoder.decode(ManagedPackageRecord.self, from: records[0].payload)
        XCTAssertEqual(tombstone.state, .uninstalled)
    }

    func testManagedRegistrationRetryRepairsE8WithoutDuplicatingE6Receipt() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = makeFixture(suffix: "retry-handoff")
        let e6 = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("E6.sqlite"))
        let e8 = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("E8.sqlite"), managedPackageProjectionOnly: true)
        let coordinator = E6ManagedPackageRepositoryCoordinator(authoritative: e6, projection: e8)

        try await coordinator.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)
        try await e8.removeManagedPackage(packageIdentifier: fixture.record.managedPackageIdentifier)
        // Simulates process death after E6 commit / before caller observed successful E8 handoff.
        try await coordinator.registerInstalledManagedPackage(fixture.record, manifest: fixture.manifest, receipt: fixture.receipt)

        let authority = try await e6.managedPackages()
        let projection = try await e8.managedPackages()
        XCTAssertEqual(authority.count, 1)
        XCTAssertEqual(authority.first?.receiptIdentifier, fixture.receipt.receiptIdentifier)
        XCTAssertEqual(projection.count, 1)
        XCTAssertEqual(projection.first?.receiptIdentifier, fixture.receipt.receiptIdentifier)
        let persistedReceipt = try await e6.managedInstallReceipt(packageIdentifier: fixture.record.managedPackageIdentifier)
        XCTAssertEqual(persistedReceipt, fixture.receipt)
    }

    private func makeFixture(suffix: String) -> (record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt) {
        let plugin = "plugin.build85.\(suffix)"
        let package = "im.managed.build85.\(suffix)"
        let digest = String(repeating: "e", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: plugin, sourceRelativePath: "Payload.dylib",
            destinationPath: "/inject/Build85-\(suffix).dylib", componentKind: "Dylib", sha256: digest)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: package, inputFormat: .dylib,
            pluginIdentifiers: [plugin], components: [component])
        let deployment = E6DeploymentReceipt(transactionID: "tx-build85-\(suffix)", completedOperationCount: 1,
            artifacts: [.init(destinationPath: component.destinationPath, backupPath: nil, previousSHA256: nil, installedSHA256: digest)])
        let receipt = ManagedInstallReceipt(manifestIdentifier: manifest.manifestIdentifier,
            transactionIdentifier: deployment.transactionID, verifiedArtifactSHA256: [component.destinationPath: digest],
            isDeploymentVerified: true, deploymentReceipt: deployment, identitySnapshotSHA256: nil)
        let record = ManagedPackageRecord(managedPackageIdentifier: package, displayName: "Build85 \(suffix)",
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: receipt.receiptIdentifier,
            pluginIdentifiers: [plugin])
        return (record, manifest, receipt)
    }

    private func tableNames(at url: URL) throws -> Set<String> {
        var db: OpaquePointer?; guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db else { throw NSError(domain: "sqlite", code: 1) }
        defer { sqlite3_close(db) }
        var statement: OpaquePointer?; guard sqlite3_prepare_v2(db, "SELECT name FROM sqlite_master WHERE type='table'", -1, &statement, nil) == SQLITE_OK, let statement else { throw NSError(domain: "sqlite", code: 2) }
        defer { sqlite3_finalize(statement) }
        var result = Set<String>(); while sqlite3_step(statement) == SQLITE_ROW { if let name = sqlite3_column_text(statement, 0) { result.insert(String(cString: name)) } }
        return result
    }

    private func tableCounts(at url: URL, tables: [String]) throws -> [String: Int] {
        var db: OpaquePointer?; guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY, nil) == SQLITE_OK, let db else { throw NSError(domain: "sqlite", code: 1) }
        defer { sqlite3_close(db) }
        var result: [String: Int] = [:]
        for table in tables {
            var statement: OpaquePointer?; guard sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM \(table)", -1, &statement, nil) == SQLITE_OK, let statement else { throw NSError(domain: "sqlite", code: 2) }
            defer { sqlite3_finalize(statement) }; guard sqlite3_step(statement) == SQLITE_ROW else { throw NSError(domain: "sqlite", code: 3) }
            result[table] = Int(sqlite3_column_int(statement, 0))
        }
        return result
    }
}

private actor FaultingProjectionStore: E8ManagedPackageProjectionStore {
    private let failRegister: Bool
    private var packages: [ManagedPackageRecord] = []
    init(failRegister: Bool) { self.failRegister = failRegister }
    func reconcileManagedPackageProjection(candidates: [E8ManagedPackageProjectionCandidate],
        invalidPackageIdentifiers: Set<String>, authoritativePackageIdentifiers: Set<String>) async throws {
        for identifier in invalidPackageIdentifiers where packages.contains(where: { $0.managedPackageIdentifier == identifier }) {
            try await updateManagedPackageProjectionState(packageIdentifier: identifier, state: .needsReconciliation)
        }
        for candidate in candidates {
            if packages.contains(where: { $0.managedPackageIdentifier == candidate.record.managedPackageIdentifier }) {
                try await replaceManagedPackage(candidate.record, manifest: candidate.manifest, receipt: candidate.receipt,
                    expectedPreviousReceiptIdentifier: packages.first(where: { $0.managedPackageIdentifier == candidate.record.managedPackageIdentifier })?.receiptIdentifier ?? "")
            } else {
                try await registerInstalledManagedPackage(candidate.record, manifest: candidate.manifest, receipt: candidate.receipt)
            }
        }
        packages.removeAll { !authoritativePackageIdentifiers.contains($0.managedPackageIdentifier) }
    }
    func updateManagedPackageProjectionState(packageIdentifier: String, state: ManagedPackageInventoryState) async throws {}
    func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt) async throws {
        if failRegister { throw E6E8ManagedPackageConsistencyError.projectionCommitFailed("injected") }
        packages.append(record)
    }
    func removeManagedPackage(packageIdentifier: String) async throws { packages.removeAll { $0.managedPackageIdentifier == packageIdentifier } }
    func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws {
        packages.removeAll { $0.managedPackageIdentifier == record.managedPackageIdentifier }; packages.append(record)
    }
}
