import Foundation

public enum E6E8ManagedPackageConsistencyError: Error, LocalizedError, Equatable {
    case projectionCommitFailed(String)
    case authoritativeCommitFailed(String)
    case rollbackFailed(String)
    case authoritativeIdentityConflict(String)
    case sharedProjectionPublicationFailed(String)
    public var errorDescription: String? {
        switch self {
        case .projectionCommitFailed(let reason): return "E6 权威记录已提交，但 E8 库存投影提交失败，需要按 E6 权威数据重建：\(reason)"
        case .authoritativeCommitFailed(let reason): return "E8 投影已更新，但 E6 权威记录提交失败，需要恢复 E8 投影：\(reason)"
        case .rollbackFailed(let reason): return "E6/E8 跨库补偿失败，必须保留 Journal 并进入人工/受控对账：\(reason)"
        case .authoritativeIdentityConflict(let reason): return "E6 已存在同一 Managed Package ID，但 Receipt/Manifest/身份不一致；拒绝重复登记或覆盖：\(reason)"
        case .sharedProjectionPublicationFailed(let reason): return "E6/E8 权威提交已完成，但九域共享身份投影发布失败；保留已验证文件和权威记录，等待 E6 恢复重发：\(reason)"
        }
    }
}

/// Application-level saga coordinator. It never claims a cross-database atomic transaction.
/// E6 commits first; E8 projection follows. A failed projection is recoverable from E6 authority.
public struct E6ManagedPackageRepositoryCoordinator: E6ManagedPackageStore, Sendable {
    private let authoritative: any E6ManagedPackageStore
    private let projection: any E8ManagedPackageProjectionStore
    private let sharedPublisher: E6ManagedPackageSharedDataPublisher?

    public init(authoritative: any E6ManagedPackageStore, projection: any E8ManagedPackageProjectionStore,
                sharedPublisher: E6ManagedPackageSharedDataPublisher? = nil) {
        self.authoritative = authoritative
        self.projection = projection
        self.sharedPublisher = sharedPublisher
    }

    public func managedPackages() async throws -> [ManagedPackageRecord] {
        try await authoritative.managedPackages()
    }
    public func managedManifest(packageIdentifier: String) async throws -> ManagedPackageManifest? {
        try await authoritative.managedManifest(packageIdentifier: packageIdentifier)
    }
    public func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt? {
        try await authoritative.managedInstallReceipt(packageIdentifier: packageIdentifier)
    }

    public func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                                receipt: ManagedInstallReceipt) async throws {
        // Crash/retry idempotency: E6 may already have committed while the process died
        // before E8 projection commit. Never INSERT the same package a second time; prove
        // the complete authoritative identity tuple, then rebuild E8 from E6 authority.
        if let existing = try await authoritative.managedPackages().first(where: {
            $0.managedPackageIdentifier == record.managedPackageIdentifier
        }) {
            let existingManifest = try await authoritative.managedManifest(packageIdentifier: record.managedPackageIdentifier)
            let existingReceipt = try await authoritative.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier)
            guard existing == record, existingManifest == manifest, existingReceipt == receipt,
                  receipt.isDeploymentVerified else {
                throw E6E8ManagedPackageConsistencyError.authoritativeIdentityConflict(
                    "Package=\(record.managedPackageIdentifier), existingReceipt=\(existing.receiptIdentifier), requestedReceipt=\(receipt.receiptIdentifier)")
            }
            try await reconcileInventoryProjection()
            return
        }
        try await authoritative.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        do {
            try await projection.registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
        } catch {
            let projectionFailure = error.localizedDescription
            do {
                // The installer will roll back the just-deployed files after this failure.
                // Remove E6's tentative ownership record first so no receipt survives that rollback.
                try await authoritative.removeManagedPackage(packageIdentifier: record.managedPackageIdentifier)
            } catch {
                // If compensation cannot be proven, the installer must preserve the verified
                // deployment and leave the journal unresolved rather than blindly rolling files back.
                throw E6E8ManagedPackageConsistencyError.rollbackFailed(
                    "E8 projection failed (\(projectionFailure)); E6 tentative record removal failed (\(error.localizedDescription))")
            }
            throw E6E8ManagedPackageConsistencyError.projectionCommitFailed(projectionFailure)
        }
        do { try await sharedPublisher?.publish(record) }
        catch { throw E6E8ManagedPackageConsistencyError.sharedProjectionPublicationFailed(error.localizedDescription) }
    }

    public func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                      receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws {
        let oldRecord = try await authoritative.managedPackages().first {
            $0.managedPackageIdentifier == record.managedPackageIdentifier
        }
        guard let oldRecord,
              let oldManifest = try await authoritative.managedManifest(packageIdentifier: record.managedPackageIdentifier),
              let oldReceipt = try await authoritative.managedInstallReceipt(packageIdentifier: record.managedPackageIdentifier),
              oldReceipt.receiptIdentifier == expectedPreviousReceiptIdentifier else {
            throw ManagedPackageLifecycleStoreError.receiptUnavailable
        }
        try await authoritative.replaceManagedPackage(record, manifest: manifest, receipt: receipt,
            expectedPreviousReceiptIdentifier: expectedPreviousReceiptIdentifier)
        do {
            try await projection.replaceManagedPackage(record, manifest: manifest, receipt: receipt,
                expectedPreviousReceiptIdentifier: expectedPreviousReceiptIdentifier)
        } catch {
            do {
                try await authoritative.replaceManagedPackage(oldRecord, manifest: oldManifest, receipt: oldReceipt,
                    expectedPreviousReceiptIdentifier: receipt.receiptIdentifier)
            } catch {
                throw E6E8ManagedPackageConsistencyError.rollbackFailed(error.localizedDescription)
            }
            throw E6E8ManagedPackageConsistencyError.projectionCommitFailed(error.localizedDescription)
        }
        do { try await sharedPublisher?.publish(record) }
        catch { throw E6E8ManagedPackageConsistencyError.sharedProjectionPublicationFailed(error.localizedDescription) }
    }


    /// Rebuilds E8's managed inventory projection from E6 authority. It is safe to rerun after
    /// a crash between the two commits; E6 receipts are never read from E8.
    public func reconcileInventoryProjection() async throws {
        let authoritativePackages = try await authoritative.managedPackages()
        var candidates: [E8ManagedPackageProjectionCandidate] = []
        var invalidIdentifiers = Set<String>()
        for package in authoritativePackages {
            guard let manifest = try await authoritative.managedManifest(packageIdentifier: package.managedPackageIdentifier),
                  let receipt = try await authoritative.managedInstallReceipt(packageIdentifier: package.managedPackageIdentifier),
                  receipt.isDeploymentVerified, receipt.manifestIdentifier == manifest.manifestIdentifier,
                  receipt.receiptIdentifier == package.receiptIdentifier else {
                invalidIdentifiers.insert(package.managedPackageIdentifier)
                continue
            }
            candidates.append(E8ManagedPackageProjectionCandidate(record: package, manifest: manifest, receipt: receipt))
        }
        // E8 performs the comparison against its own derived store. E6 sends only verified
        // E6-owned candidates and never reads E8's SQLite projection as a consumer.
        try await projection.reconcileManagedPackageProjection(candidates: candidates,
            invalidPackageIdentifiers: invalidIdentifiers,
            authoritativePackageIdentifiers: Set(authoritativePackages.map(\.managedPackageIdentifier)))
        do { try await sharedPublisher?.publishAll() }
        catch { throw E6E8ManagedPackageConsistencyError.sharedProjectionPublicationFailed(error.localizedDescription) }
    }

    public func reconcileManagedPackages() async throws -> ManagedPackageReconciliationReport {
        let report = try await authoritative.reconcileManagedPackages()
        for package in try await authoritative.managedPackages() {
            try await projection.updateManagedPackageProjectionState(packageIdentifier: package.managedPackageIdentifier, state: package.state)
        }
        do { try await sharedPublisher?.publishAll() }
        catch { throw E6E8ManagedPackageConsistencyError.sharedProjectionPublicationFailed(error.localizedDescription) }
        return report
    }

    public func removeManagedPackage(packageIdentifier: String) async throws {
        let removedRecord = try await authoritative.managedPackages().first {
            $0.managedPackageIdentifier == packageIdentifier
        }
        // Remove the projection first. If the E6 authority commit fails, the projection can be
        // deterministically republished from E6; the authoritative receipt remains intact.
        try await projection.removeManagedPackage(packageIdentifier: packageIdentifier)
        do {
            try await authoritative.removeManagedPackage(packageIdentifier: packageIdentifier)
        } catch {
            let failure = error.localizedDescription
            // E6 file rollback has already completed. Re-evaluate E6 authority against disk and
            // restore an explicit needs-reconciliation projection rather than showing it installed.
            do {
                _ = try await authoritative.reconcileManagedPackages()
                try await reconcileInventoryProjection()
            } catch {
                throw E6E8ManagedPackageConsistencyError.rollbackFailed(
                    "E6 Receipt removal failed (\(failure)); follow-up reconciliation failed (\(error.localizedDescription))")
            }
            throw E6E8ManagedPackageConsistencyError.authoritativeCommitFailed(failure)
        }
        if let removedRecord {
            do { try await sharedPublisher?.publishRemoval(removedRecord) }
            catch { throw E6E8ManagedPackageConsistencyError.sharedProjectionPublicationFailed(error.localizedDescription) }
        }
    }
}
