import Foundation

/// A policy decision applies only when new analysis work is required. It never gates reads
/// from the canonical BIC database, preserving the v4.1 read/execute permission separation.
public struct BinaryIntelligenceAnalysisPolicy: Sendable {
    public struct Limits: Sendable, Equatable {
        public let maximumInputBytes: Int
        public let maximumCapabilities: Int
        public let maximumConcurrentAnalyses: Int
        public let maximumDurationSeconds: TimeInterval
        public init(maximumInputBytes: Int, maximumCapabilities: Int, maximumConcurrentAnalyses: Int, maximumDurationSeconds: TimeInterval) {
            self.maximumInputBytes = maximumInputBytes
            self.maximumCapabilities = maximumCapabilities
            self.maximumConcurrentAnalyses = maximumConcurrentAnalyses
            self.maximumDurationSeconds = maximumDurationSeconds
        }
    }

    public struct Decision: Sendable, Equatable {
        public let level: BinaryIntelligenceAnalysisLevel
        public let limits: Limits
        public let reason: String
    }

    public struct ScannerBudget: Sendable, Equatable {
        public let maximumBinaryBytes: UInt64 = 1024 * 1024 * 1024
        // Inventory completeness is not constrained by arbitrary image-count caps.
        // Resource safety is enforced per file, by concurrency, deadlines and cancellation.
        public let maximumImagesPerApplication = Int.max
        public let maximumImagesPerPlugin = Int.max
        public let maximumTotalApplicationImages = Int.max
        public let maximumTotalPluginImages = Int.max
        public let maximumOnDemandImages = Int.max
        public init() {}
    }

    public let scannerBudget = ScannerBudget()
    public init() {}

    public func level(for consumer: BinaryIntelligenceConsumer) -> BinaryIntelligenceAnalysisLevel {
        let baseline: BinaryIntelligenceAnalysisLevel
        switch consumer {
        case .applicationInventoryScanner, .pluginInventoryScanner:
            baseline = .inventoryDiscovery
        case .dyldCacheScanner:
            baseline = .dyldCacheAnalysis
        case .applicationDetail, .pluginDetail:
            baseline = .detailEnrichment
        case .injectionPreparation:
            baseline = .injectionPreparation
        case .e1InputProcessing, .e2DEBConversion, .e3PluginAnalysis, .e4ApplicationAnalysis,
             .e5PlistConfiguration, .e6ManagedInstallation, .e7EnvironmentAnalysis,
             .e8InventoryManagement, .e9RepositoryManagement:
            baseline = .businessDemand
        }
        // The consumer identity establishes the authorized tier. The explicit request is
        // validated separately and cannot self-promote to a higher execution tier.
        return baseline
    }

    /// Per-business execution budgets are intentionally distinct while the canonical read
    /// surface remains identical. These are resource/execution boundaries, not data-visibility rules.
    private static func businessLimits(for consumer: BinaryIntelligenceConsumer) -> Limits {
        switch consumer {
        case .e1InputProcessing:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 2, maximumDurationSeconds: 60)
        case .e2DEBConversion:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 90)
        case .e3PluginAnalysis:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 2, maximumDurationSeconds: 90)
        case .e4ApplicationAnalysis:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 2, maximumDurationSeconds: 90)
        case .e5PlistConfiguration:
            return Limits(maximumInputBytes: 512 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 45)
        case .e6ManagedInstallation:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 60)
        case .e7EnvironmentAnalysis:
            return Limits(maximumInputBytes: 512 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 45)
        case .e8InventoryManagement:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 2, maximumDurationSeconds: 60)
        case .e9RepositoryManagement:
            return Limits(maximumInputBytes: 512 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 45)
        case .applicationInventoryScanner, .pluginInventoryScanner:
            return Limits(maximumInputBytes: 1024 * 1024 * 1024,
                maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count,
                maximumConcurrentAnalyses: 2, maximumDurationSeconds: 60)
        case .dyldCacheScanner, .applicationDetail, .pluginDetail, .injectionPreparation:
            return Limits(maximumInputBytes: 512 * 1024 * 1024, maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 60)
        }
    }

    /// Explicit execution matrix. All nine business domains and both inventory scanners may
    /// request every canonical Mach-O/Objective-C capability. dyld Cache is a separate typed
    /// operation and is available to all nine business domains plus the dedicated cache scanner.
    /// Advanced pointer-ownership operations remain on their dedicated typed API, never a generic
    /// Mach-O evidence request. This matrix governs execution only, never evidence reads.
    public static func permittedExecutionCapabilities(for consumer: BinaryIntelligenceConsumer) -> Set<BinaryAnalysisCapability> {
        switch consumer {
        case .dyldCacheScanner:
            return [.dyldSharedCache]
        case .applicationInventoryScanner, .pluginInventoryScanner, .applicationDetail, .pluginDetail,
             .injectionPreparation, .e1InputProcessing, .e2DEBConversion, .e3PluginAnalysis,
             .e4ApplicationAnalysis, .e5PlistConfiguration, .e6ManagedInstallation,
             .e7EnvironmentAnalysis, .e8InventoryManagement, .e9RepositoryManagement:
            return BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.union([.dyldSharedCache])
        }
    }

    public func evaluate(request: BinaryAnalysisRequest, consumer: BinaryIntelligenceConsumer,
                         capabilities: Set<BinaryAnalysisCapability>, mode: BinaryIntelligenceExecutionMode) throws -> Decision {
        let expectedLevel = self.level(for: consumer)
        let level = expectedLevel
        guard request.requestedAnalysisLevel == nil || request.requestedAnalysisLevel == expectedLevel else {
            throw BinaryIntelligenceError.policyRejected("请求方不能自行提升或更改分析等级；consumer=\(consumer.rawValue), expected=\(expectedLevel.rawValue)。")
        }
        var limits: Limits
        if capabilities == [.dyldSharedCache] {
            // Cache analysis has a domain-specific input/CPU profile regardless of which
            // authorized consumer requested it; the consumer identity remains in provenance.
            limits = Limits(maximumInputBytes: 8 * 1024 * 1024 * 1024, maximumCapabilities: 1,
                maximumConcurrentAnalyses: 1, maximumDurationSeconds: 120)
        } else {
            switch level {
            case .inventoryDiscovery:
                limits = Limits(maximumInputBytes: 1024 * 1024 * 1024,
                    maximumCapabilities: BinaryIntelligenceCapabilityCatalog.machOAndObjectiveCCanonicalCapabilities.count,
                    maximumConcurrentAnalyses: 2, maximumDurationSeconds: 60)
            case .detailEnrichment:
                limits = Limits(maximumInputBytes: 512 * 1024 * 1024, maximumCapabilities: 10, maximumConcurrentAnalyses: 2, maximumDurationSeconds: 30)
            case .injectionPreparation:
                limits = Limits(maximumInputBytes: 1024 * 1024 * 1024, maximumCapabilities: BinaryAnalysisCapability.allCases.count, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 90)
            case .dyldCacheAnalysis:
                limits = Limits(maximumInputBytes: 8 * 1024 * 1024 * 1024, maximumCapabilities: 1, maximumConcurrentAnalyses: 1, maximumDurationSeconds: 120)
            case .businessDemand:
                limits = Self.businessLimits(for: consumer)
            }
        }
        #if os(iOS) || os(macOS)
        let processInfo = ProcessInfo.processInfo
        if processInfo.isLowPowerModeEnabled || processInfo.thermalState == .serious || processInfo.thermalState == .critical {
            limits = Limits(maximumInputBytes: limits.maximumInputBytes,
                maximumCapabilities: limits.maximumCapabilities, maximumConcurrentAnalyses: 1,
                maximumDurationSeconds: limits.maximumDurationSeconds)
        } else if processInfo.thermalState == .fair, limits.maximumConcurrentAnalyses > 1 {
            limits = Limits(maximumInputBytes: limits.maximumInputBytes,
                maximumCapabilities: limits.maximumCapabilities, maximumConcurrentAnalyses: 1,
                maximumDurationSeconds: limits.maximumDurationSeconds)
        }
        #endif
        let permitted = Self.permittedExecutionCapabilities(for: consumer)
        let denied = capabilities.subtracting(permitted)
        guard denied.isEmpty else {
            throw BinaryIntelligenceError.policyRejected("consumer=\(consumer.rawValue) 无权执行这些 BIC Capability：\(denied.map(\.rawValue).sorted().joined(separator: ", "))。读取已有 BIC 数据不受此执行权限限制。")
        }
        guard !capabilities.isEmpty else {
            throw BinaryIntelligenceError.policyRejected("分析请求没有缺失的 Capability；禁止启动空分析任务。")
        }
        guard request.data.count <= limits.maximumInputBytes else {
            throw BinaryIntelligenceError.policyRejected("输入超过 \(level.rawValue) 单文件预算：\(request.data.count) > \(limits.maximumInputBytes) bytes。")
        }
        guard capabilities.count <= limits.maximumCapabilities else {
            throw BinaryIntelligenceError.policyRejected("请求 Capability 数量超过 \(level.rawValue) 上限：\(capabilities.count) > \(limits.maximumCapabilities)。")
        }
        if capabilities.contains(.dyldSharedCache), capabilities != [.dyldSharedCache] {
            throw BinaryIntelligenceError.policyRejected("dyld Shared Cache 必须通过独立的 typed Cache 请求接口执行，不能与 Mach-O/Objective-C 请求混合。")
        }
        let nonCanonical = capabilities.filter {
            BinaryIntelligenceCapabilityCatalog.route(for: $0) == .advancedOperationOnly
        }
        guard nonCanonical.isEmpty else {
            throw BinaryIntelligenceError.policyRejected("高级操作不能伪装成普通 Mach-O Evidence 请求：\(nonCanonical.map(\.rawValue).sorted().joined(separator: ", "))。")
        }
        if mode == .forceRefresh, level == .inventoryDiscovery,
           request.requestPriority == .background {
            throw BinaryIntelligenceError.policyRejected("后台库存发现请求不得强制刷新；用户刷新或明确深度任务可申请 Force Refresh。")
        }
        return Decision(level: level, limits: limits,
                        reason: "consumer=\(consumer.rawValue), level=\(level.rawValue), mode=\(mode.rawValue)")
    }
}

/// Priority-aware, cancellation-aware global permit scheduler. A waiting task polls through
/// actor suspension so cancellation can remove it without leaving a stranded continuation.
actor BinaryIntelligenceExecutionScheduler {
    private struct Waiter {
        let id: UInt64
        let limit: Int
        let priority: BinaryIntelligenceRequestPriority
    }
    private var active = 0
    private var nextID: UInt64 = 0
    private var waiters: [Waiter] = []

    func acquire(limit: Int, priority: BinaryIntelligenceRequestPriority) async throws {
        let boundedLimit = max(1, limit)
        let id = nextID
        nextID &+= 1
        if active < boundedLimit && waiters.isEmpty {
            active += 1
            return
        }
        waiters.append(Waiter(id: id, limit: boundedLimit, priority: priority))
        waiters.sort {
            if $0.priority != $1.priority { return $0.priority.rawValue > $1.priority.rawValue }
            return $0.id < $1.id
        }
        while true {
            if Task.isCancelled {
                waiters.removeAll { $0.id == id }
                throw CancellationError()
            }
            if let first = waiters.first, first.id == id, active < boundedLimit {
                waiters.removeFirst()
                active += 1
                return
            }
            do { try await Task.sleep(nanoseconds: 10_000_000) }
            catch {
                waiters.removeAll { $0.id == id }
                throw error
            }
        }
    }

    func release() {
        active = max(0, active - 1)
    }
}
