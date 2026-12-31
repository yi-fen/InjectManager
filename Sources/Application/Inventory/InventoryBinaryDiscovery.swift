import Foundation

/// Inventory-only binary discovery. It enriches discovered APP/plugin identities with canonical
/// read-only BIC evidence; resource scheduling is bounded, but image-count caps do not truncate inventory.
public protocol InventoryBinaryDiscovering: Sendable {
    func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin]) async -> InventoryBinaryDiscoveryResult
    func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin],
                scanSession: BinaryIntelligenceScanSession) async -> InventoryBinaryDiscoveryResult
    func analyzeOnDemand(paths: [String], ownerIdentity: String, consumer: BinaryIntelligenceConsumer,
                         capabilities: Set<BinaryAnalysisCapability>, scanSession: BinaryIntelligenceScanSession) async -> [InventoryBinaryEvidencePresentation]
    func analyzeSharedCaches(scanSession: BinaryIntelligenceScanSession) async -> [DyldSharedCacheEvidenceReport]
}

public extension InventoryBinaryDiscovering {
    func analyzeSharedCaches(scanSession: BinaryIntelligenceScanSession) async -> [DyldSharedCacheEvidenceReport] { [] }
    func analyzeOnDemand(paths: [String], ownerIdentity: String, consumer: BinaryIntelligenceConsumer,
                         capabilities: Set<BinaryAnalysisCapability>, scanSession: BinaryIntelligenceScanSession) async -> [InventoryBinaryEvidencePresentation] { [] }
    func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin],
                scanSession: BinaryIntelligenceScanSession) async -> InventoryBinaryDiscoveryResult {
        await enrich(applications: applications, plugins: plugins)
    }
}

public struct InventoryBinaryDiscoveryResult: Sendable {
    public let applications: [InventoryApplication]
    public let plugins: [InventoryPlugin]
    public let warnings: [String]
    /// Ephemeral presentation payload. Canonical evidence is persisted only by BIC.
    public let presentationByOwner: [String: [InventoryBinaryEvidencePresentation]]
    public init(applications: [InventoryApplication], plugins: [InventoryPlugin], warnings: [String] = [], presentationByOwner: [String: [InventoryBinaryEvidencePresentation]] = [:]) {
        self.applications = applications; self.plugins = plugins; self.warnings = warnings; self.presentationByOwner = presentationByOwner
    }
}

public struct NoopInventoryBinaryDiscovery: InventoryBinaryDiscovering {
    public init() {}
    public func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin]) async -> InventoryBinaryDiscoveryResult {
        .init(applications: applications, plugins: plugins)
    }
}
