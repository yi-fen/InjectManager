import Foundation

/// E6-owned authoritative Managed Package persistence contract.
public protocol E6ManagedPackageStore: E6ManagedPackageRegistrationPort, Sendable {
    func managedPackages() async throws -> [ManagedPackageRecord]
    func managedManifest(packageIdentifier: String) async throws -> ManagedPackageManifest?
    func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt?
    func removeManagedPackage(packageIdentifier: String) async throws
    func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                               receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws
    func reconcileManagedPackages() async throws -> ManagedPackageReconciliationReport
}

/// Verified E6 facts submitted to E8 so E8 can reconcile its own derived inventory projection.
public struct E8ManagedPackageProjectionCandidate: Sendable {
    public let record: ManagedPackageRecord
    public let manifest: ManagedPackageManifest
    public let receipt: ManagedInstallReceipt
    public init(record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt) {
        self.record = record; self.manifest = manifest; self.receipt = receipt
    }
}

/// E8 stores a derived inventory projection and cannot return or authorize E6 receipts.
/// Reconciliation is executed by E8 internally; E6 never reads E8's projection database.
public protocol E8ManagedPackageProjectionStore: Sendable {
    func reconcileManagedPackageProjection(candidates: [E8ManagedPackageProjectionCandidate],
        invalidPackageIdentifiers: Set<String>, authoritativePackageIdentifiers: Set<String>) async throws
    func updateManagedPackageProjectionState(packageIdentifier: String, state: ManagedPackageInventoryState) async throws
    func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                         receipt: ManagedInstallReceipt) async throws
    func removeManagedPackage(packageIdentifier: String) async throws
    func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                               receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws
}

/// One-time migration capability implemented only by the E6 infrastructure repository.
public protocol E6ManagedPackageLegacyImporting: Sendable {
    func importLegacyStore(at sourceURL: URL) async throws -> Int
}

/// Durable removal history used to replay cross-business tombstones after a crash.
public protocol E6ManagedPackageTombstoneReading: Sendable {
    func managedPackageTombstones() async throws -> [ManagedPackageRecord]
}
