import Foundation

public struct ApplicationInventoryScan: Sendable {
    public let applications: [InventoryApplication]
    public let metadata: InventoryScanMetadata
    public init(applications: [InventoryApplication], metadata: InventoryScanMetadata) { self.applications = applications; self.metadata = metadata }
}
public struct PluginInventoryScan: Sendable {
    public let plugins: [InventoryPlugin]
    public let metadata: InventoryScanMetadata
    public init(plugins: [InventoryPlugin], metadata: InventoryScanMetadata) { self.plugins = plugins; self.metadata = metadata }
}
public protocol ApplicationInventoryScanning: Sendable { func scan() async throws -> ApplicationInventoryScan }
public protocol PluginInventoryScanning: Sendable { func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan }
public struct DPKGPackageInventoryScan: Sendable {
    public let packages: [InventoryDPKGPackage]
    public let metadata: InventoryScanMetadata
    public init(packages: [InventoryDPKGPackage], metadata: InventoryScanMetadata) { self.packages = packages; self.metadata = metadata }
}
public protocol DPKGPackageInventoryScanning: Sendable { func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan }
public struct InventoryScanBatchCommit: Sendable {
    public let scanIdentifier: String
    public let applications: [InventoryApplication]
    public let applicationMetadata: InventoryScanMetadata
    public let plugins: [InventoryPlugin]
    public let pluginMetadata: InventoryScanMetadata
    public let dpkgPackages: [InventoryDPKGPackage]
    public let dpkgMetadata: InventoryScanMetadata
    public init(scanIdentifier: String, applications: [InventoryApplication], applicationMetadata: InventoryScanMetadata,
                plugins: [InventoryPlugin], pluginMetadata: InventoryScanMetadata,
                dpkgPackages: [InventoryDPKGPackage], dpkgMetadata: InventoryScanMetadata) {
        self.scanIdentifier = scanIdentifier; self.applications = applications; self.applicationMetadata = applicationMetadata
        self.plugins = plugins; self.pluginMetadata = pluginMetadata; self.dpkgPackages = dpkgPackages; self.dpkgMetadata = dpkgMetadata
    }
}
public struct InventorySnapshotCompleteness: Codable, Equatable, Sendable {
    public let isAuthoritative: Bool
    public let isComplete: Bool
    public init(isAuthoritative: Bool, isComplete: Bool) {
        self.isAuthoritative = isAuthoritative; self.isComplete = isComplete
    }
}

public protocol InventoryRepository: Sendable {
    func inventorySnapshotCompleteness() async throws -> InventorySnapshotCompleteness?
    func commitInventoryScanBatch(_ batch: InventoryScanBatchCommit) async throws -> ManagedPackageReconciliationReport
    func replaceApplications(_ records: [InventoryApplication], metadata: InventoryScanMetadata) async throws
    func replacePlugins(_ records: [InventoryPlugin], metadata: InventoryScanMetadata) async throws
    func replaceDPKGPackages(_ records: [InventoryDPKGPackage], metadata: InventoryScanMetadata) async throws
    func dpkgPackages() async throws -> [InventoryDPKGPackage]
    func dpkgPackageScanMetadata() async throws -> InventoryScanMetadata?
    func applications() async throws -> [InventoryApplication]
    func plugins() async throws -> [InventoryPlugin]
    func managedPackages() async throws -> [ManagedPackageRecord]
    func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt?
    func removeManagedPackage(packageIdentifier: String) async throws
    func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws
    func reconcileManagedPackages() async throws -> ManagedPackageReconciliationReport
    func injectionPolicy() async throws -> InventoryInjectionPolicy
    func setPackageGlobalEnabled(_ enabled: Bool, pluginIdentifiers: [String]) async throws
    func setApplicationPluginEnabled(_ enabled: Bool?, pluginIdentifier: String, bundleIdentifier: String) async throws
    func replaceExtendedAssociations(_ bundleIdentifiers: Set<String>, pluginIdentifier: String) async throws
}

public extension InventoryRepository {
    func inventorySnapshotCompleteness() async throws -> InventorySnapshotCompleteness? { nil }
    func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt? { nil }
    func removeManagedPackage(packageIdentifier: String) async throws { throw ManagedPackageLifecycleStoreError.unsupported }
    func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest, receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws { throw ManagedPackageLifecycleStoreError.unsupported }
}
public enum ManagedPackageLifecycleStoreError: Error { case unsupported, receiptUnavailable, packageNotFound }
