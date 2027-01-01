import Foundation

/// Bridges every discovered APP/plugin executable-bearing component to the shared BIC.
/// Inventory scans request the full canonical Mach-O + Objective-C evidence surface; read-through
/// avoids duplicate work and only missing/invalid coverage is executed and persisted by BIC.
public struct DefaultInventoryBinaryDiscovery: InventoryBinaryDiscovering, Sendable {
    private let gateway: any BinaryIntelligenceGateway
    public let maximumBinaryBytes: UInt64
    public let maximumImagesPerApplication: Int
    public let maximumImagesPerPlugin: Int
    public let maximumTotalApplicationImages: Int
    public let maximumTotalPluginImages: Int
    private let policy: BinaryIntelligenceAnalysisPolicy
    private let dyldCacheLocator: DefaultDyldSharedCacheLocator
    /// Two image analyses may overlap; the BIC gateway remains the global execution authority.
    private let maximumConcurrentImageAnalyses: Int
    private let maximumConcurrentImageBytes: UInt64
    /// Shared across APP and Plugin child tasks so their combined in-flight file buffers stay bounded.
    private let imageInputBudget: InventoryBICInputByteBudget
    private let maximumTraversalEntriesPerBundle: Int
    private let maximumTraversalDepth: Int
    private let maximumTraversalDuration: TimeInterval
    private let maximumMachOFilesPerBundle: Int

    public init(gateway: any BinaryIntelligenceGateway, policy: BinaryIntelligenceAnalysisPolicy = BinaryIntelligenceAnalysisPolicy(),
                dyldCacheLocator: DefaultDyldSharedCacheLocator = DefaultDyldSharedCacheLocator(),
                maximumBinaryBytes: UInt64? = nil, maximumImagesPerApplication: Int? = nil, maximumImagesPerPlugin: Int? = nil,
                maximumTotalApplicationImages: Int? = nil, maximumTotalPluginImages: Int? = nil,
                maximumConcurrentImageAnalyses: Int = 2, maximumConcurrentImageBytes: UInt64 = 1024 * 1024 * 1024,
                maximumTraversalEntriesPerBundle: Int = 100_000, maximumTraversalDepth: Int = 64,
                maximumTraversalDuration: TimeInterval = 30, maximumMachOFilesPerBundle: Int = 8_192) {
        self.gateway = gateway; self.policy = policy; self.dyldCacheLocator = dyldCacheLocator
        let budget = policy.scannerBudget
        self.maximumBinaryBytes = maximumBinaryBytes ?? budget.maximumBinaryBytes
        self.maximumImagesPerApplication = max(1, maximumImagesPerApplication ?? budget.maximumImagesPerApplication)
        self.maximumImagesPerPlugin = max(1, maximumImagesPerPlugin ?? budget.maximumImagesPerPlugin)
        self.maximumTotalApplicationImages = max(1, maximumTotalApplicationImages ?? budget.maximumTotalApplicationImages)
        self.maximumTotalPluginImages = max(1, maximumTotalPluginImages ?? budget.maximumTotalPluginImages)
        self.maximumConcurrentImageAnalyses = min(2, max(1, maximumConcurrentImageAnalyses))
        self.maximumConcurrentImageBytes = max(self.maximumBinaryBytes, maximumConcurrentImageBytes)
        self.imageInputBudget = InventoryBICInputByteBudget(capacity: self.maximumConcurrentImageBytes)
        self.maximumTraversalEntriesPerBundle = max(1, maximumTraversalEntriesPerBundle)
        self.maximumTraversalDepth = max(1, maximumTraversalDepth)
        self.maximumTraversalDuration = max(0.1, maximumTraversalDuration)
        self.maximumMachOFilesPerBundle = max(1, maximumMachOFilesPerBundle)
    }

    public func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin]) async -> InventoryBinaryDiscoveryResult {
        await enrich(applications: applications, plugins: plugins,
                     scanSession: BinaryIntelligenceScanSession(trigger: .pageEntry))
    }

    public func enrich(applications: [InventoryApplication], plugins: [InventoryPlugin],
                       scanSession: BinaryIntelligenceScanSession) async -> InventoryBinaryDiscoveryResult {
        // APP and Plugin evidence discovery proceed concurrently. The shared BIC gateway's
        // scheduler remains the global two-analysis ceiling, including competing consumers.
        async let appResult = enrichApplications(applications, scanSession: scanSession)
        async let pluginResult = enrichPlugins(plugins, scanSession: scanSession)
        let (apps, plugins) = await (appResult, pluginResult)
        var warnings = apps.warnings + plugins.warnings
        if Task.isCancelled {
            return .init(applications: apps.records, plugins: plugins.records,
                warnings: warnings + ["BIC 扫描取消；dyld Cache 分析未启动。"],
                presentationByOwner: apps.presentationByOwner.merging(plugins.presentationByOwner) { first, _ in first })
        }
        let cacheScan = await analyzeSharedCachesWithDiagnostics(scanSession: scanSession)
        warnings.append(contentsOf: cacheScan.warnings)
        return .init(applications: apps.records, plugins: plugins.records, warnings: warnings,
            presentationByOwner: apps.presentationByOwner.merging(plugins.presentationByOwner) { first, _ in first })
    }

    private func enrichApplications(_ applications: [InventoryApplication], scanSession: BinaryIntelligenceScanSession)
        async -> (records: [InventoryApplication], presentationByOwner: [String: [InventoryBinaryEvidencePresentation]], warnings: [String]) {
        var warnings: [String] = []
        var records: [InventoryApplication] = []
        var presentation: [String: [InventoryBinaryEvidencePresentation]] = [:]
        var remainingBudget = maximumTotalApplicationImages
        var budgetWarning = false
        for app in applications {
            if Task.isCancelled { warnings.append("BIC APP 扫描已取消；未处理的 APP 保留库存身份。"); break }
            if remainingBudget == 0 {
                if !budgetWarning { warnings.append("APP 库存二进制证据达到全局上限（\(maximumTotalApplicationImages)）；其余 APP 保留库存但本轮不分析二进制。"); budgetWarning = true }
            } else {
                let discovery = applicationImagePaths(app)
                warnings.append(contentsOf: discovery.warnings)
                let outcome = await analyze(paths: discovery.paths, ownerPath: app.bundlePath,
                    consumer: .applicationInventoryScanner, limit: min(maximumImagesPerApplication, remainingBudget),
                    scanSession: scanSession, targetIdentity: app.bundleIdentifier, warnings: &warnings)
                remainingBudget = max(0, remainingBudget - outcome.attemptedCount)
                if !outcome.records.isEmpty { presentation["app:\(app.bundleIdentifier.lowercased())"] = outcome.records }
            }
            records.append(InventoryApplication(bundleIdentifier: app.bundleIdentifier, displayName: app.displayName,
                version: app.version, buildVersion: app.buildVersion, bundlePath: app.bundlePath,
                isSystemApplication: app.isSystemApplication, isVerified: app.isVerified,
                executableName: app.executableName, executablePath: app.executablePath,
                iconPath: app.iconPath, iconAssetName: app.iconAssetName))
        }
        return (records, presentation, warnings)
    }

    private func enrichPlugins(_ plugins: [InventoryPlugin], scanSession: BinaryIntelligenceScanSession)
        async -> (records: [InventoryPlugin], presentationByOwner: [String: [InventoryBinaryEvidencePresentation]], warnings: [String]) {
        var warnings: [String] = []
        var records: [InventoryPlugin] = []
        var presentation: [String: [InventoryBinaryEvidencePresentation]] = [:]
        var remainingBudget = maximumTotalPluginImages
        var budgetWarning = false
        for plugin in plugins {
            if Task.isCancelled { warnings.append("BIC Plugin 扫描已取消；未处理的 Plugin 保留库存身份。"); break }
            if remainingBudget == 0 {
                if !budgetWarning { warnings.append("插件库存二进制证据达到全局上限（\(maximumTotalPluginImages)）；其余插件保留库存但本轮不分析二进制。"); budgetWarning = true }
            } else {
                let discovery = pluginImagePaths(plugin)
                warnings.append(contentsOf: discovery.warnings)
                let outcome = await analyze(paths: discovery.paths, ownerPath: plugin.identifier,
                    consumer: .pluginInventoryScanner, limit: min(maximumImagesPerPlugin, remainingBudget),
                    scanSession: scanSession, targetIdentity: plugin.identifier, warnings: &warnings)
                remainingBudget = max(0, remainingBudget - outcome.attemptedCount)
                if !outcome.records.isEmpty { presentation["plugin:\(plugin.identifier.lowercased())"] = outcome.records }
            }
            records.append(InventoryPlugin(identifier: plugin.identifier, displayName: plugin.displayName,
                packageIdentifier: plugin.packageIdentifier, managedPackageIdentifier: plugin.managedPackageIdentifier,
                version: plugin.version, architecture: plugin.architecture, packageStatus: plugin.packageStatus,
                ownership: plugin.ownership, packageKind: plugin.packageKind, components: plugin.components,
                associatedBundleIdentifiers: plugin.associatedBundleIdentifiers, isVerified: plugin.isVerified,
                author: plugin.author, maintainer: plugin.maintainer, sourceName: plugin.sourceName,
                packageDatabaseRoot: plugin.packageDatabaseRoot,
                extendedAssociatedBundleIdentifiers: plugin.extendedAssociatedBundleIdentifiers))
        }
        return (records, presentation, warnings)
    }

    /// Scanner-owned dyld cache request. It is independent from per-image Mach-O requests and
    /// uses the same scan-session identity. Cache bytes are memory-mapped to avoid an eager full copy.
    public func analyzeSharedCaches(scanSession: BinaryIntelligenceScanSession) async -> [DyldSharedCacheEvidenceReport] {
        await analyzeSharedCachesWithDiagnostics(scanSession: scanSession).reports
    }

    private func analyzeSharedCachesWithDiagnostics(scanSession: BinaryIntelligenceScanSession) async -> (reports: [DyldSharedCacheEvidenceReport], warnings: [String]) {
        var reports: [DyldSharedCacheEvidenceReport] = []
        var warnings: [String] = []
        for url in dyldCacheLocator.locatePrimaryCaches() {
            if Task.isCancelled { warnings.append("dyld Shared Cache 扫描已取消。"); break }
            do {
                guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey]),
                      values.isRegularFile == true, values.isSymbolicLink != true,
                      let size = values.fileSize, size > 0, UInt64(size) <= 8 * 1024 * 1024 * 1024 else {
                    throw BinaryIntelligenceError.malformedInput("dyld shared cache is not a safe regular file or exceeds the 8 GiB analysis limit")
                }
                let data = try Data(contentsOf: url, options: [.mappedIfSafe])
                let context = BinaryIntelligenceEvidenceContext(scanSession: scanSession,
                    targetIdentity: url.lastPathComponent, source: BinaryIntelligenceConsumer.dyldCacheScanner.rawValue)
                let request = DyldSharedCacheAnalysisRequest(inputID: url.path, data: data, evidenceContext: context)
                // Inventory refresh re-discovers cache identity; it is not an instruction to rerun BIC.
                // Explicit technical invalidation/refresh is a separate BIC operation.
                reports.append(try await gateway.analyzeSharedCache(request, for: .dyldCacheScanner, mode: .readThrough))
            } catch {
                warnings.append("dyld Shared Cache 扫描失败：\(url.path)：\(error.localizedDescription)")
            }
        }
        return (reports, warnings)
    }

    /// L2/L3 demand path. The scanner only reads bounded regular files; every technical
    /// parse and evidence write still goes through the single BIC Gateway.
    public func analyzeOnDemand(paths: [String], ownerIdentity: String, consumer: BinaryIntelligenceConsumer,
                                capabilities: Set<BinaryAnalysisCapability>, scanSession: BinaryIntelligenceScanSession) async -> [InventoryBinaryEvidencePresentation] {
        var warnings: [String] = []
        var discovered: [URL] = []
        for path in paths {
            if Task.isCancelled { warnings.append("按需 BIC 文件发现已取消。"); break }
            let url = URL(fileURLWithPath: path).standardizedFileURL
            if safeRegularFile(url) { if hasMachOMagic(url) { discovered.append(url) } }
            else if safeDirectory(url) {
                let result = machOFiles(under: url)
                discovered.append(contentsOf: result.paths)
                if let warning = result.warning { warnings.append(warning) }
            }
        }
        let urls = uniqueURLs(discovered)
        return await analyze(paths: urls, ownerPath: ownerIdentity, consumer: consumer, limit: min(urls.count, policy.scannerBudget.maximumOnDemandImages),
            scanSession: scanSession, targetIdentity: ownerIdentity, capabilities: capabilities, warnings: &warnings).records
    }

    private func applicationImagePaths(_ app: InventoryApplication) -> (paths: [URL], warnings: [String]) {
        let root = URL(fileURLWithPath: app.bundlePath).standardizedFileURL
        let discovered = machOFiles(under: root)
        var candidates = discovered.paths
        if let executablePath = app.executablePath {
            let executable = URL(fileURLWithPath: executablePath).standardizedFileURL
            if safeRegularFile(executable), hasMachOMagic(executable) { candidates.append(executable) }
        }
        return (uniqueURLs(candidates), discovered.warning.map { [$0] } ?? [])
    }

    private func pluginImagePaths(_ plugin: InventoryPlugin) -> (paths: [URL], warnings: [String]) {
        var paths: [URL] = []
        var warnings: [String] = []
        for component in plugin.components {
            if Task.isCancelled { warnings.append("Plugin 二进制发现已取消：\(plugin.identifier)"); break }
            let url = URL(fileURLWithPath: component.path).standardizedFileURL
            if safeRegularFile(url), hasMachOMagic(url) { paths.append(url) }
            else if safeDirectory(url) {
                let result = machOFiles(under: url)
                paths.append(contentsOf: result.paths)
                if let warning = result.warning { warnings.append(warning) }
            }
        }
        return (uniqueURLs(paths), warnings)
    }

    /// Recursive Mach-O discovery has hard work budgets. Truncation is always reported so
    /// callers cannot mistake a resource-limited evidence pass for complete binary coverage.
    private func machOFiles(under root: URL) -> (paths: [URL], warning: String?) {
        guard safeDirectory(root),
              let enumerator = FileManager.default.enumerator(at: root,
                includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey], options: []) else { return ([], nil) }
        let started = Date()
        var visited = 0
        var matches: [URL] = []
        var stopReason: String?
        while let url = enumerator.nextObject() as? URL {
            if Task.isCancelled { stopReason = "已取消"; break }
            visited += 1
            if visited > maximumTraversalEntriesPerBundle { stopReason = "目录项达到上限 \(maximumTraversalEntriesPerBundle)"; break }
            if Date().timeIntervalSince(started) > maximumTraversalDuration { stopReason = "遍历超过 \(Int(maximumTraversalDuration)) 秒预算"; break }
            if enumerator.level > maximumTraversalDepth { enumerator.skipDescendants(); continue }
            guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]) else { continue }
            if values.isSymbolicLink == true { enumerator.skipDescendants(); continue }
            if values.isRegularFile == true, hasMachOMagic(url) {
                matches.append(url.standardizedFileURL)
                if matches.count >= maximumMachOFilesPerBundle { stopReason = "Mach-O 文件达到上限 \(maximumMachOFilesPerBundle)"; break }
            }
        }
        let warning = stopReason.map { "二进制目录发现未完整完成（\($0)）：\(root.path)；未发现的文件不会被标记为已分析。" }
        return (matches, warning)
    }

    private func hasMachOMagic(_ url: URL) -> Bool {
        guard safeRegularFile(url),
              let prefix = try? DurablePOSIXFile.readInventoryArtifactPrefix(url, byteCount: 4) else { return false }
        return BinaryFileMagic.isMachO(prefix)
    }

    private func analyze(paths: [URL], ownerPath: String, consumer: BinaryIntelligenceConsumer, limit: Int,
                         scanSession: BinaryIntelligenceScanSession, targetIdentity: String,
                         capabilities: Set<BinaryAnalysisCapability> = BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities,
                         warnings: inout [String]) async -> (records: [InventoryBinaryEvidencePresentation], attemptedCount: Int) {
        struct Candidate: Sendable { let url: URL; let relative: String; let byteCount: UInt64 }
        var candidates: [Candidate] = []
        let maximumRequests = max(0, limit)
        var stoppedAtLimit = false
        for url in paths {
            if Task.isCancelled { warnings.append("BIC Mach-O 请求准备已取消：\(ownerPath)"); break }
            guard safeRegularFile(url), hasMachOMagic(url) else { continue }
            guard let size = fileSize(url), size > 0 else {
                warnings.append("Mach-O 文件大小不可读取，本轮未提交 BIC：\(url.path)"); continue
            }
            guard size <= maximumBinaryBytes else {
                warnings.append("Mach-O 超过扫描器单文件执行预算（\(maximumBinaryBytes) bytes），保留库存身份但本轮未提交 BIC：\(url.path)"); continue
            }
            if candidates.count >= maximumRequests { stoppedAtLimit = true; break }
            candidates.append(Candidate(url: url, relative: relativePath(url.path, ownerPath: ownerPath), byteCount: size))
        }
        var records: [InventoryBinaryEvidencePresentation] = []
        var attempted = 0
        let workerLimit = max(1, maximumConcurrentImageAnalyses)
        var nextCandidate = 0
        while nextCandidate < candidates.count {
            if Task.isCancelled { warnings.append("BIC Mach-O 分析已取消：\(ownerPath)"); break }
            var batch: [Candidate] = []
            var batchBytes: UInt64 = 0
            while nextCandidate < candidates.count && batch.count < workerLimit {
                let candidate = candidates[nextCandidate]
                if !batch.isEmpty && candidate.byteCount > maximumConcurrentImageBytes - min(batchBytes, maximumConcurrentImageBytes) { break }
                batch.append(candidate)
                batchBytes += candidate.byteCount
                nextCandidate += 1
                if batchBytes >= maximumConcurrentImageBytes { break }
            }
            let batchResults = await withTaskGroup(of: (InventoryBinaryEvidencePresentation?, String?, Bool).self,
                                                   returning: [(InventoryBinaryEvidencePresentation?, String?, Bool)].self) { group in
                for candidate in batch {
                    group.addTask {
                        await analyzeOne(candidate.url, byteCount: candidate.byteCount, relative: candidate.relative,
                            ownerPath: ownerPath, consumer: consumer, capabilities: capabilities,
                            scanSession: scanSession, targetIdentity: targetIdentity)
                    }
                }
                var values: [(InventoryBinaryEvidencePresentation?, String?, Bool)] = []
                for await value in group { values.append(value) }
                return values
            }
            for (record, warning, didAttempt) in batchResults {
                if let record { records.append(record) }
                if let warning { warnings.append(warning) }
                if didAttempt { attempted += 1 }
            }
        }
        if stoppedAtLimit { warnings.append("库存二进制证据达到扫描上限（\(maximumRequests) 个 Mach-O 请求）：\(ownerPath)") }
        return (records.sorted { $0.relativePath < $1.relativePath }, attempted)
    }

    private func analyzeOne(_ url: URL, byteCount: UInt64, relative: String, ownerPath: String,
                            consumer: BinaryIntelligenceConsumer, capabilities: Set<BinaryAnalysisCapability>,
                            scanSession: BinaryIntelligenceScanSession, targetIdentity: String)
        async -> (InventoryBinaryEvidencePresentation?, String?, Bool) {
        var reservedBytes = false
        do {
            try Task.checkCancellation()
            try await imageInputBudget.acquire(byteCount)
            reservedBytes = true
            let data = try readRegularFile(url, maximumBytes: maximumBinaryBytes)
            guard BinaryFileMagic.isMachO(data) else { return (nil, nil, false) }
            let level: BinaryIntelligenceAnalysisLevel
            let priority: BinaryIntelligenceRequestPriority
            switch scanSession.trigger {
            case .pageEntry: level = .inventoryDiscovery; priority = .background
            case .userRefresh: level = .inventoryDiscovery; priority = .userInitiated
            case .detailEntry: level = .detailEnrichment; priority = .userInitiated
            case .injectionPreparation: level = .injectionPreparation; priority = .critical
            }
            let request = BinaryAnalysisRequest(inputID: ownerPath, relativePath: relative, data: data,
                requestedCapabilities: capabilities,
                evidenceContext: BinaryIntelligenceEvidenceContext(scanSession: scanSession,
                    targetIdentity: targetIdentity, source: consumer.rawValue),
                requestedAnalysisLevel: level, requestPriority: priority)
            // A user inventory refresh must reuse valid content-identical BIC evidence.
            // Force-refresh belongs to an explicit technical-evidence refresh operation, not inventory discovery.
            let report = try await gateway.execute(request, for: consumer, mode: .readThrough).report
            try Task.checkCancellation()
            await imageInputBudget.release(byteCount)
            reservedBytes = false
            return (InventoryBinaryEvidencePresentation(relativePath: relative, report: report), nil, true)
        } catch is CancellationError {
            if reservedBytes { await imageInputBudget.release(byteCount) }
            return (nil, nil, false)
        } catch {
            if reservedBytes { await imageInputBudget.release(byteCount) }
            return (nil, "库存二进制证据读取/分析失败：\(url.path)：\(error.localizedDescription)", true)
        }
    }

    private func readRegularFile(_ url: URL, maximumBytes: UInt64) throws -> Data {
        guard maximumBytes <= UInt64(Int.max),
              let data = try DurablePOSIXFile.readInventoryArtifact(url, maximumBytes: Int(maximumBytes)) else {
            throw BinaryIntelligenceError.malformedInput("unsafe, missing, or oversized file")
        }
        return data
    }
    private func safeRegularFile(_ url: URL) -> Bool {
        guard let v = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return v.isRegularFile == true && v.isSymbolicLink != true
    }
    private func safeDirectory(_ url: URL) -> Bool {
        guard let v = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return v.isDirectory == true && v.isSymbolicLink != true
    }
    private func fileSize(_ url: URL) -> UInt64? {
        guard let v = try? url.resourceValues(forKeys: [.fileSizeKey]), let n = v.fileSize, n >= 0 else { return nil }
        return UInt64(n)
    }
    private func uniqueURLs(_ urls: [URL]) -> [URL] {
        var seen = Set<String>(); return urls.filter { seen.insert($0.standardizedFileURL.path).inserted }
    }
    private func relativePath(_ path: String, ownerPath: String) -> String {
        if path.hasPrefix(ownerPath + "/") { return String(path.dropFirst(ownerPath.count + 1)) }
        return path
    }

}


/// A cancellation-aware weighted semaphore for in-flight BIC input buffers.
/// One shared actor instance is used by APP and Plugin discovery tasks.
actor InventoryBICInputByteBudget {
    private let capacity: UInt64
    private var reserved: UInt64 = 0

    init(capacity: UInt64) { self.capacity = max(1, capacity) }

    func acquire(_ requestedBytes: UInt64) async throws {
        let weight = min(max(1, requestedBytes), capacity)
        while reserved > capacity - weight {
            try Task.checkCancellation()
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        try Task.checkCancellation()
        reserved += weight
    }

    func release(_ requestedBytes: UInt64) {
        let weight = min(max(1, requestedBytes), capacity)
        reserved = reserved >= weight ? reserved - weight : 0
    }

    func reservedBytes() -> UInt64 { reserved }
}
