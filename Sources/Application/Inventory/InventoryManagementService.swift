import Foundation

/// Coordinates one user-visible inventory task. Discovery remains split by domain,
/// while the task shares a single snapshot/index for association and reconciliation.
public struct InventoryManagementService: Sendable {
    private let repository: any InventoryRepository
    private let applicationScanner: any ApplicationInventoryScanning
    private let pluginScanner: any PluginInventoryScanning
    private let dpkgPackageScanner: any DPKGPackageInventoryScanning
    private let environmentDetector: any DeviceEnvironmentDetecting
    private let binaryDiscovery: any InventoryBinaryDiscovering
    private let e8Publisher: E8InventoryRepositoryPublisher?
    private let e6SharedDataReader: BusinessDataDomainReader?
    private let e7SharedDataReader: BusinessDataDomainReader?
    private let managedPackageReconciliation: (@Sendable () async throws -> ManagedPackageReconciliationReport)?
    /// E9 refreshes its own local-association projections after E8 commits a complete snapshot.
    /// Failure is reported as a warning; E8 remains authoritative and E9 invalidations stay durable.
    private let afterCommittedSnapshot: (@Sendable () async throws -> Void)?
    private let associationAuditor = InventoryAssociationIntegrityAuditor()
    /// Serializes whole-device scans so an older, slower discovery pass cannot publish
    /// after a newer pass and roll the shared APP/Plugin/DPKG snapshot backwards.
    private let scanGate = InventoryScanGate()

    public init(repository: any InventoryRepository,
                applicationScanner: any ApplicationInventoryScanning = BoundedApplicationInventoryScanner(),
                pluginScanner: any PluginInventoryScanning = DpkgPluginInventoryScanner(),
                dpkgPackageScanner: any DPKGPackageInventoryScanning = DpkgPackageInventoryScanner(),
                environmentDetector: any DeviceEnvironmentDetecting = DeviceEnvironmentDetector(),
                binaryDiscovery: any InventoryBinaryDiscovering = NoopInventoryBinaryDiscovery(),
                e8Publisher: E8InventoryRepositoryPublisher? = nil,
                e6SharedDataReader: BusinessDataDomainReader? = nil,
                e7SharedDataReader: BusinessDataDomainReader? = nil,
                managedPackageReconciliation: (@Sendable () async throws -> ManagedPackageReconciliationReport)? = nil,
                afterCommittedSnapshot: (@Sendable () async throws -> Void)? = nil) {
        self.repository = repository; self.applicationScanner = applicationScanner
        self.pluginScanner = pluginScanner; self.dpkgPackageScanner = dpkgPackageScanner
        self.environmentDetector = environmentDetector; self.binaryDiscovery = binaryDiscovery
        self.e8Publisher = e8Publisher
        self.e6SharedDataReader = e6SharedDataReader
        self.e7SharedDataReader = e7SharedDataReader
        self.managedPackageReconciliation = managedPackageReconciliation
        self.afterCommittedSnapshot = afterCommittedSnapshot
    }

    public func load() async throws -> (applications: [InventoryApplication], plugins: [InventoryPlugin]) {
        async let apps = repository.applications(); async let plugins = repository.plugins()
        return try await (apps, plugins)
    }
    /// L2: detail-page evidence is loaded only for the selected APP or Plugin.
    public func analyzeApplicationDetail(_ app: InventoryApplication) async -> [InventoryBinaryEvidencePresentation] {
        let paths = ([app.executablePath].compactMap { $0 })
        let session = BinaryIntelligenceScanSession(trigger: .detailEntry)
        let capabilities: Set<BinaryAnalysisCapability> = [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .objectiveCSections, .objectiveCMetadata]
        return await binaryDiscovery.analyzeOnDemand(paths: paths, ownerIdentity: app.bundleIdentifier,
            consumer: .applicationDetail, capabilities: capabilities, scanSession: session)
    }

    public func analyzePluginDetail(_ plugin: InventoryPlugin) async -> [InventoryBinaryEvidencePresentation] {
        await analyzePluginDetail(plugin, scanSession: BinaryIntelligenceScanSession(trigger: .detailEntry))
    }

    private func analyzePluginDetail(_ plugin: InventoryPlugin, scanSession: BinaryIntelligenceScanSession) async -> [InventoryBinaryEvidencePresentation] {
        let paths = plugin.components.map(\.path)
        let capabilities: Set<BinaryAnalysisCapability> = [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies, .objectiveCSections, .objectiveCMetadata]
        return await binaryDiscovery.analyzeOnDemand(paths: paths, ownerIdentity: plugin.identifier,
            consumer: .pluginDetail, capabilities: capabilities, scanSession: scanSession)
    }

    /// A Package detail is one logical request: all of its Plugin components share one
    /// provenance session, while analysis remains bounded to the selected Package.
    public func analyzePackageDetail(_ packagePlugins: [InventoryPlugin]) async -> [String: [InventoryBinaryEvidencePresentation]] {
        let session = BinaryIntelligenceScanSession(trigger: .detailEntry)
        var result: [String: [InventoryBinaryEvidencePresentation]] = [:]
        var seen = Set<String>()
        for plugin in packagePlugins.sorted(by: { $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending }) {
            guard seen.insert(plugin.identifier.lowercased()).inserted else { continue }
            result[plugin.identifier.lowercased()] = await analyzePluginDetail(plugin, scanSession: session)
        }
        return result
    }

    /// L3: target-scoped deep analysis. Only the chosen APP and its associated candidates
    /// are submitted; this never fans out over the global inventory.
    public func prepareInjectionAnalysis(application: InventoryApplication, candidates: [InventoryPlugin]) async -> [InventoryBinaryEvidencePresentation] {
        let session = BinaryIntelligenceScanSession(trigger: .injectionPreparation)
        let deep: Set<BinaryAnalysisCapability> = [.machOHeader, .universalBinary, .loadCommands, .sections, .dependencies,
            .symbolTable, .exports, .binds, .objectiveCSections, .objectiveCMetadata, .linkEdit, .chainedFixups]
        let appRecords = await binaryDiscovery.analyzeOnDemand(paths: [application.executablePath].compactMap { $0 },
            ownerIdentity: application.bundleIdentifier, consumer: .injectionPreparation, capabilities: deep, scanSession: session)
        var candidateRecords: [InventoryBinaryEvidencePresentation] = []
        var seenCandidates = Set<String>()
        for plugin in candidates.sorted(by: { $0.identifier.localizedCaseInsensitiveCompare($1.identifier) == .orderedAscending }) {
            guard seenCandidates.insert(plugin.identifier.lowercased()).inserted else { continue }
            candidateRecords += await binaryDiscovery.analyzeOnDemand(paths: plugin.components.map(\.path),
                ownerIdentity: plugin.identifier, consumer: .injectionPreparation, capabilities: deep, scanSession: session)
        }
        return appRecords + candidateRecords
    }

    /// Cross-domain E6 identity reads always use the universal SharedBusinessData reader.
    /// The E6 store dependency below is retained only for explicit E6 reconciliation commands.
    public func managedPackages() async throws -> [ManagedPackageRecord] {
        guard let e6SharedDataReader else { throw SharedBusinessDataError.invalidContract }
        var records: [SharedBusinessDataRecord] = []
        var cursor: SharedBusinessDataRecord?
        while true {
            let page = try await e6SharedDataReader.read(SharedBusinessDataQuery(requester: .e8Inventory,
                owner: .e6InstallationDeployment, kind: .managedPackageIdentity, limit: 500,
                afterUpdatedAt: cursor?.updatedAt, afterRecordID: cursor?.id))
            records += page
            guard page.count == 500, let last = page.last else { break }
            cursor = last
        }
        return try records.map { try JSONDecoder.businessDataDecoder.decode(ManagedPackageRecord.self, from: $0.payload) }
    }
    public func dpkgPackages() async throws -> [InventoryDPKGPackage] { try await repository.dpkgPackages() }
    public func dpkgPackageScanMetadata() async throws -> InventoryScanMetadata? { try await repository.dpkgPackageScanMetadata() }
    public func inventorySnapshotCompleteness() async throws -> InventorySnapshotCompleteness? { try await repository.inventorySnapshotCompleteness() }
    public func injectionPolicy() async throws -> InventoryInjectionPolicy { try await repository.injectionPolicy() }

    public func setPackageGlobalEnabled(_ enabled: Bool, pluginIdentifiers: [String]) async throws {
        let plugins = try await repository.plugins()
        let selected = pluginIdentifiers.compactMap { identifier in plugins.first { $0.identifier.caseInsensitiveCompare(identifier) == .orderedSame } }
        let requested = Set(pluginIdentifiers.map { $0.lowercased() })
        guard Set(selected.map { $0.identifier.lowercased() }) == requested else {
            throw InjectionConfigurationError.pluginNotFound("Package 中存在未找到的 Plugin")
        }
        guard selected.allSatisfy({ $0.ownership != .unknown }) else {
            throw InjectionConfigurationError.unknownPluginNotManageable("Package 含有归属未知的 Plugin")
        }
        try await repository.setPackageGlobalEnabled(enabled, pluginIdentifiers: selected.map(\.identifier))
        try await publishCurrentInventoryProjection(correlation: "package-policy")
    }

    public func setApplicationPluginEnabled(_ enabled: Bool?, pluginIdentifier: String, bundleIdentifier: String) async throws {
        let (apps, plugins) = try await load()
        guard let plugin = plugins.first(where: { $0.identifier.caseInsensitiveCompare(pluginIdentifier) == .orderedSame }) else {
            throw InjectionConfigurationError.pluginNotFound(pluginIdentifier)
        }
        guard plugin.ownership != .unknown else { throw InjectionConfigurationError.unknownPluginNotManageable(pluginIdentifier) }
        guard apps.contains(where: { $0.bundleIdentifier.caseInsensitiveCompare(bundleIdentifier) == .orderedSame }) else {
            throw InjectionConfigurationError.applicationNotFound(bundleIdentifier)
        }
        try await repository.setApplicationPluginEnabled(enabled, pluginIdentifier: plugin.identifier, bundleIdentifier: bundleIdentifier)
        try await publishCurrentInventoryProjection(correlation: "application-plugin-policy")
    }

    public func replaceExtendedAssociations(_ bundleIdentifiers: Set<String>, pluginIdentifier: String) async throws {
        let (apps, plugins) = try await load()
        guard let plugin = plugins.first(where: { $0.identifier.caseInsensitiveCompare(pluginIdentifier) == .orderedSame }) else {
            throw InjectionConfigurationError.pluginNotFound(pluginIdentifier)
        }
        // Relationship metadata may be edited for loose/Unknown components. This does not
        // make the plugin DPKG/Managed-installed and does not authorize E6 deployment;
        // the presentation layer must skip Filter synthesis/deployment for Unknown.
        let native = Set(plugin.associatedBundleIdentifiers.map { $0.lowercased() })
        let existing = Set(plugin.extendedAssociatedBundleIdentifiers.map { $0.lowercased() })
        let knownApps = Set(apps.map { $0.bundleIdentifier.lowercased() })
        let normalized = Set(bundleIdentifiers.map { $0.lowercased() }).subtracting(native)
        // Existing orphaned extension links remain removable/preservable even if an APP
        // temporarily disappears from discovery; only newly added targets must be known.
        let additions = normalized.subtracting(existing)
        guard additions.isSubset(of: knownApps) else {
            let missing = additions.subtracting(knownApps).sorted().first ?? "unknown"
            throw InjectionConfigurationError.applicationNotFound(missing)
        }
        try await repository.replaceExtendedAssociations(normalized, pluginIdentifier: plugin.identifier)
        try await publishCurrentInventoryProjection(correlation: "plugin-application-relationship")
    }

    /// Re-publishes the E8-owned state after an individual policy or relationship mutation.
    /// The snapshot marker is emitted last by the publisher, so consumers never treat a
    /// partially written set of updated projections as the new committed snapshot.
    private func publishCurrentInventoryProjection(correlation: String) async throws {
        guard let e8Publisher else { return }
        let applications = try await repository.applications()
        let plugins = try await repository.plugins()
        let dpkgPackages = try await repository.dpkgPackages()
        let policy = try await repository.injectionPolicy()
        let completeness = try await repository.inventorySnapshotCompleteness()
        let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
        let scanID = "e8-\(correlation)-\(revision)"
        try await e8Publisher.publishCommittedSnapshot(applications: applications, plugins: plugins,
            dpkgPackages: dpkgPackages, policy: policy, scanID: scanID, revision: revision,
            isAuthoritative: completeness?.isAuthoritative == true, isComplete: completeness?.isComplete == true)
    }

    /// The only full-inventory entry point: both discoverers run under one scan ID,
    /// then their facts are joined before the shared inventory is refreshed.
    @discardableResult public func scanInventory(trigger: BinaryIntelligenceScanTrigger = .pageEntry) async throws -> UnifiedInventoryScanReport {
        try await scanGate.acquire()
        do {
            try Task.checkCancellation()
            let report = try await scanInventoryUnlocked(trigger: trigger)
            await scanGate.release()
            return report
        } catch {
            await scanGate.release()
            throw error
        }
    }

    private func scanInventoryUnlocked(trigger: BinaryIntelligenceScanTrigger) async throws -> UnifiedInventoryScanReport {
        let scanSession = BinaryIntelligenceScanSession(identifier: UUID().uuidString, startedAt: .now, trigger: trigger)
        let scanID = scanSession.identifier
        async let appReport = applicationScanner.scan()
        let env: DeviceEnvironmentSnapshot
        if let e7SharedDataReader,
           let row = try? await e7SharedDataReader.read(SharedBusinessDataQuery(requester: .e8Inventory,
                owner: .e7EnvironmentManagement, kind: .environmentProfile, entityID: "current", limit: 1)).first,
           let profile = try? JSONDecoder.businessDataDecoder.decode(EnvironmentInjectionProfile.self, from: row.payload),
           Date().timeIntervalSince(profile.capturedAt) >= 0,
           Date().timeIntervalSince(profile.capturedAt) <= 300 {
            env = profile.environment
        } else {
            // Startup/test fallback only. Normal production startup publishes E7 first;
            // E8 never reimplements framework/path/gate analysis.
            env = await environmentDetector.detect()
        }
        async let pluginReport = pluginScanner.scan(environment: env)
        async let dpkgPackageReport = dpkgPackageScanner.scan(environment: env)
        let (apps, scannedPlugins, dpkgPackages) = try await (appReport, pluginReport, dpkgPackageReport)
        try Task.checkCancellation()
        // Build38 InventoryStore merged Managed Package ownership back over loose filesystem discovery.
        // The current scanner assigns path-based IDs to the same deployed files; suppress those unknown
        // duplicates and retain the receipt-backed E8 plugin record as the canonical inventory identity.
        let persistedPlugins = try await repository.plugins()
        let managedPlugins = persistedPlugins.filter { $0.managedPackageIdentifier != nil }
        let managedIDs = Set(managedPlugins.map { $0.identifier.lowercased() })
        let canonicalPath: (String) -> String = {
            URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path
        }
        let managedPaths = Set(managedPlugins.flatMap { $0.components.map { canonicalPath($0.path) } })
        let packageOwnedPaths = Set(scannedPlugins.plugins
            .filter { $0.ownership != .unknown }
            .flatMap { $0.components.map { canonicalPath($0.path) } })
        var suppressedManagedDuplicates = 0
        let filteredScannedPlugins = scannedPlugins.plugins.filter { plugin in
            if managedIDs.contains(plugin.identifier.lowercased()) { return false }
            guard plugin.ownership == .unknown else { return true }
            let paths = Set(plugin.components.map { canonicalPath($0.path) })
            let overlapsCanonicalOwner = !paths.isDisjoint(with: managedPaths) || !paths.isDisjoint(with: packageOwnedPaths)
            if overlapsCanonicalOwner { suppressedManagedDuplicates += 1 }
            return !overlapsCanonicalOwner
        }
        let mergedPlugins = filteredScannedPlugins + managedPlugins
        // Inventory list scanning is identity/ownership discovery only. Deep Mach-O,
        // Objective-C and dyld-cache analysis runs from detail/injection requests via
        // analyzeOnDemand; running it for every bundle on page entry can keep the first
        // scan busy for minutes and prevents the committed inventory from appearing.
        let binary = InventoryBinaryDiscoveryResult(applications: apps.applications, plugins: mergedPlugins)
        try Task.checkCancellation()
        var warnings = apps.metadata.warnings + scannedPlugins.metadata.warnings + dpkgPackages.metadata.warnings
        if suppressedManagedDuplicates > 0 {
            warnings.append("已合并 \(suppressedManagedDuplicates) 个与 DPKG 或 Managed 软件包路径重复的本地组件记录。")
        }
        // Aggregate authority is true only when every required source is authoritative.
        // Per-source authority remains available on each InventoryScanMetadata.
        let authoritative = apps.metadata.isAuthoritative && scannedPlugins.metadata.isAuthoritative && dpkgPackages.metadata.isAuthoritative
        let complete = apps.metadata.isComplete && scannedPlugins.metadata.isComplete && dpkgPackages.metadata.isComplete

        // Association is a pure join over this run's two discovery outputs; no extra
        // filesystem reads and no Objective-C/Mach-O deep analysis are triggered.
        let discoveryIndex = InventoryDiscoveryIndex(applications: binary.applications, plugins: binary.plugins)
        let associationReport = associationAuditor.audit(index: discoveryIndex)
        warnings.append(contentsOf: associationReport.warnings)

        let batchScannedAt = Date()
        let appMetadata = InventoryScanMetadata(scanID: scanID + ":applications", scannedAt: batchScannedAt, source: "unified-inventory/application-discovery",
            warnings: apps.metadata.warnings, isAuthoritative: apps.metadata.isAuthoritative, isComplete: apps.metadata.isComplete)
        let pluginMetadata = InventoryScanMetadata(scanID: scanID + ":plugins", scannedAt: batchScannedAt, source: "unified-inventory/plugin-discovery+managed-ownership-merge+association",
            warnings: scannedPlugins.metadata.warnings + associationReport.warnings + binary.warnings,
            isAuthoritative: scannedPlugins.metadata.isAuthoritative, isComplete: scannedPlugins.metadata.isComplete)
        let batch = InventoryScanBatchCommit(scanIdentifier: scanID,
            applications: binary.applications, applicationMetadata: appMetadata,
            plugins: associationReport.plugins, pluginMetadata: pluginMetadata,
            dpkgPackages: dpkgPackages.packages,
            dpkgMetadata: InventoryScanMetadata(scanID: scanID + ":dpkgPackages", scannedAt: batchScannedAt,
                source: "unified-inventory/dpkg-package-discovery", warnings: dpkgPackages.metadata.warnings,
                isAuthoritative: dpkgPackages.metadata.isAuthoritative, isComplete: dpkgPackages.metadata.isComplete))
        try Task.checkCancellation()
        let inventoryCommit = try await repository.commitInventoryScanBatch(batch)
        // After E8's atomic commit, finish reconciliation and projection publication even if
        // the UI task is canceled. Otherwise a committed E8 snapshot could be left unpublished.
        // Managed ownership/receipt reconciliation is performed by E6 authority.
        let managed: ManagedPackageReconciliationReport
        managed = try await managedPackageReconciliation?() ?? inventoryCommit
        warnings.append(contentsOf: managed.warnings)
        // Publish E8 cross-domain projections only after the canonical inventory transaction commits.
        if let e8Publisher {
            let revision = UInt64(max(1, batchScannedAt.timeIntervalSince1970 * 1_000_000))
            let policy = try await repository.injectionPolicy()
            try await e8Publisher.publishCommittedSnapshot(applications: binary.applications,
                plugins: associationReport.plugins, dpkgPackages: dpkgPackages.packages, policy: policy, scanID: scanID,
                revision: revision, updatedAt: batchScannedAt,
                isAuthoritative: authoritative,
                isComplete: complete && managed.isComplete)
        }
        // E8 is the source of truth for installed state. Once its committed marker is
        // published, refresh E9's descriptive joins against that exact snapshot. This is
        // deliberately downstream: E9 failure cannot roll back or downgrade E8's commit.
        if authoritative && complete && managed.isComplete, let afterCommittedSnapshot {
            do { try await afterCommittedSnapshot() }
            catch { warnings.append("E8 库存已提交；E9 本机关联刷新待恢复：\(error.localizedDescription)") }
        }
        return UnifiedInventoryScanReport(scanIdentifier: scanID, applications: binary.applications,
            plugins: associationReport.plugins, binaryEvidencePresentationByOwner: binary.presentationByOwner, dpkgPackageCount: dpkgPackages.packages.filter { $0.currentState == .installed }.count,
            isAuthoritative: authoritative,
            isComplete: complete && managed.isComplete, warnings: warnings,
            managedReconciliation: managed)
    }


}

actor InventoryScanGate {
    private struct Waiter {
        let id: UUID
        let continuation: CheckedContinuation<Void, Error>
    }
    private var occupied = false
    private var waiters: [Waiter] = []

    func acquire() async throws {
        try Task.checkCancellation()
        if !occupied { occupied = true; return }
        let identifier = UUID()
        let _: Void = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
                if Task.isCancelled {
                    continuation.resume(throwing: CancellationError())
                } else {
                    waiters.append(Waiter(id: identifier, continuation: continuation))
                }
            }
        } onCancel: {
            Task { await self.cancelWaiter(identifier) }
        }
    }

    private func cancelWaiter(_ identifier: UUID) {
        guard let index = waiters.firstIndex(where: { $0.id == identifier }) else { return }
        let waiter = waiters.remove(at: index)
        waiter.continuation.resume(throwing: CancellationError())
    }

    func release() {
        if waiters.isEmpty { occupied = false }
        else { waiters.removeFirst().continuation.resume() }
    }
}

public struct UnifiedInventoryScanReport: Sendable {
    public let scanIdentifier: String
    public let applications: [InventoryApplication]
    public let plugins: [InventoryPlugin]
    public let binaryEvidencePresentationByOwner: [String: [InventoryBinaryEvidencePresentation]]
    public let dpkgPackageCount: Int
    public let isAuthoritative: Bool
    public let isComplete: Bool
    public let warnings: [String]
    public let managedReconciliation: ManagedPackageReconciliationReport
}

/// Facts shared by APP and plugin association. This is intentionally ephemeral and
/// scoped to one scan; it is not a stale persistent cache.
public struct InventoryDiscoveryIndex: Sendable {
    public let applicationsByBundleIdentifier: [String: InventoryApplication]
    public let pluginsByIdentifier: [String: InventoryPlugin]
    public init(applications: [InventoryApplication], plugins: [InventoryPlugin]) {
        applicationsByBundleIdentifier = Dictionary(applications.map { ($0.bundleIdentifier.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
        pluginsByIdentifier = Dictionary(plugins.map { ($0.identifier.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
    }
}
