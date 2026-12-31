import Foundation

/// Compiles persisted Package / APP×Plugin intent into static loader Filter.plist
/// allowlists. No target-process runtime hook or custom Loader is involved.
public struct CompatibilityConfigurationService: Sendable {
    private let engine: CompatibilityConfigurationEngine
    private let plistAdapter: any FilterPlistConfigurationAdapting
    private let rewriteAuthorization: FilterRewriteAuthorization
    private let e8FilterPolicyService: E8FilterPolicyService?
    private let sharedInventoryReader: (any SharedBusinessDataReading)?
    private let sharedPluginAnalysisReader: (any SharedBusinessDataReading)?
    private let sharedApplicationAnalysisReader: (any SharedBusinessDataReading)?
    private let sharedEnvironmentReader: (any SharedBusinessDataReading)?
    private let sharedDataPublisher: BusinessDataRepositoryPublisherAdapter?

    public init(engine: CompatibilityConfigurationEngine = .init(),
                plistAdapter: any FilterPlistConfigurationAdapting = PropertyListFilterConfigurationAdapter(),
                rewriteAuthorization: FilterRewriteAuthorization = .unavailable,
                sharedInventoryReader: (any SharedBusinessDataReading)? = nil,
                sharedPluginAnalysisReader: (any SharedBusinessDataReading)? = nil,
                sharedApplicationAnalysisReader: (any SharedBusinessDataReading)? = nil,
                sharedEnvironmentReader: (any SharedBusinessDataReading)? = nil,
                sharedDataPublisher: BusinessDataRepositoryPublisherAdapter? = nil,
                e8FilterPolicyService: E8FilterPolicyService? = nil) {
        self.engine = engine
        self.plistAdapter = plistAdapter
        self.rewriteAuthorization = rewriteAuthorization
        self.e8FilterPolicyService = e8FilterPolicyService
        self.sharedInventoryReader = sharedInventoryReader
        self.sharedPluginAnalysisReader = sharedPluginAnalysisReader
        self.sharedApplicationAnalysisReader = sharedApplicationAnalysisReader
        self.sharedEnvironmentReader = sharedEnvironmentReader
        self.sharedDataPublisher = sharedDataPublisher
    }

    public func prepare(pluginIdentifier: String, stagingDirectory: URL) async throws -> FilterConfigurationPreparationReport {
        try await prepare(pluginIdentifiers: [pluginIdentifier], stagingDirectory: stagingDirectory)
    }

    /// One Package toggle compiles every Plugin filter into a single report. The caller
    /// then submits all replacements through one E6 transaction rather than deploying
    /// each Plugin independently.
    public func prepare(pluginIdentifiers: [String], stagingDirectory: URL) async throws -> FilterConfigurationPreparationReport {
        let requested = Set(pluginIdentifiers.map { $0.lowercased() })
        guard !requested.isEmpty else { throw InjectionConfigurationError.pluginNotFound("empty Package Plugin set") }
        guard let sharedSnapshot = try await loadPublishedE8Snapshot() else {
            throw CompatibilityConfigurationError.sourceChanged(
                "E8 尚无可验证的完整共享库存快照；E5 不得绕过 SharedBusinessData 直接读取 E8 Repository")
        }
        let plugins = sharedSnapshot.plugins
        let applications = sharedSnapshot.applications
        let policy = sharedSnapshot.policy
        let selected = plugins.filter { requested.contains($0.identifier.lowercased()) }
        guard Set(selected.map { $0.identifier.lowercased() }) == requested else {
            throw InjectionConfigurationError.pluginNotFound("Package 中存在未找到的 Plugin")
        }
        guard selected.allSatisfy({ $0.ownership != .unknown && $0.isVerified }) else {
            throw CompatibilityConfigurationError.unknownOwnership("Package 含有归属未知或未验证的 Plugin")
        }

        var prepared: [PreparedFilterConfiguration] = []
        var diagnostics: [String] = []
        // E5 consumes E3/E4/E7 business projections as advisory evidence. These records
        // enrich diagnostics but never turn BIC facts into an implicit deployment permit.
        if let sharedPluginAnalysisReader {
            for plugin in selected {
                let rows = try await sharedPluginAnalysisReader.read(.init(requester: .e5CompatibilityConfiguration,
                    owner: .e3PluginAnalysis, kind: .pluginAnalysis, entityID: plugin.identifier, limit: 1))
                if let row = rows.first,
                   let analysis = try? JSONDecoder.businessDataDecoder.decode(E3PluginAnalysisRecord.self, from: row.payload) {
                    diagnostics.append("E3 已提供 Plugin 分析证据：\(analysis.pluginIdentifier)，准入阶段：\(analysis.admissionAssessment.status.rawValue)。")
                } else {
                    diagnostics.append("Plugin \(plugin.identifier) 尚无 E3 已发布业务分析；当前 Filter 准备仅使用 E8 身份/关联与 E5 策略，不推断其兼容性。")
                }
            }
        }
        if let sharedApplicationAnalysisReader {
            let targets = Set(selected.flatMap { $0.associatedBundleIdentifiers + $0.extendedAssociatedBundleIdentifiers }.map { $0.lowercased() })
            for target in targets.sorted() {
                let rows = try await sharedApplicationAnalysisReader.read(.init(requester: .e5CompatibilityConfiguration,
                    owner: .e4ApplicationAnalysis, kind: .applicationTarget, entityID: target, limit: 1))
                if let row = rows.first,
                   let analysis = try? JSONDecoder.businessDataDecoder.decode(E4ApplicationTargetRecord.self, from: row.payload) {
                    diagnostics.append("E4 已提供 APP 目标分析：\(analysis.bundleIdentifier)。")
                } else {
                    diagnostics.append("目标 APP \(target) 尚无 E4 已发布目标分析；不以缺失数据推断目标不兼容。")
                }
            }
        }
        if let sharedEnvironmentReader {
            let rows = try await sharedEnvironmentReader.read(.init(requester: .e5CompatibilityConfiguration,
                owner: .e7EnvironmentManagement, kind: .environmentProfile, entityID: "current", limit: 1))
            if !rows.isEmpty { diagnostics.append("E5 已读取 E7 当前环境画像；实际部署授权仍由执行阶段独立验证。") }
        }
        try FileManager.default.createDirectory(at: stagingDirectory, withIntermediateDirectories: true)
        do {
            for plugin in selected.sorted(by: { $0.identifier < $1.identifier }) {
                let filterComponents = plugin.components.filter {
                    $0.kind.localizedCaseInsensitiveContains("filter") && URL(fileURLWithPath: $0.path).pathExtension.lowercased() == "plist"
                }
                guard !filterComponents.isEmpty else { throw CompatibilityConfigurationError.noFilterPlist(plugin.identifier) }
                for (index, component) in filterComponents.enumerated() {
                    let source = URL(fileURLWithPath: component.path).standardizedFileURL
                    guard e8FilterPolicyService != nil,
                          let trustedAdapter = plistAdapter as? any TrustedFilterPlistConfigurationAdapting else {
                        throw CompatibilityConfigurationError.sourceChanged("缺少 E8 Filter policy owner service；拒绝使用 Plist 自带标记恢复白名单")
                    }
                    let existingBaseline = try await readPublishedFilterBaseline(path: source.path)
                    let initialInspection = try trustedAdapter.inspect(sourceURL: source, trustedBaseline: existingBaseline)
                    let baseline: FilterPolicyBaseline
                    if let existingBaseline {
                        baseline = existingBaseline
                    } else {
                        let candidate = FilterPolicyBaseline(canonicalPath: source.path,
                            originalFilterSHA256: initialInspection.sourceSHA256,
                            originalBundles: initialInspection.originalFilterBundleIdentifiers)
                        guard let e8FilterPolicyService else {
                            throw CompatibilityConfigurationError.sourceChanged("E8 Filter baseline owner service is unavailable")
                        }
                        baseline = try await e8FilterPolicyService.saveBaselineIfAbsent(candidate)
                    }
                    let inspection = try trustedAdapter.inspect(sourceURL: source, trustedBaseline: baseline)
                    let decision = try engine.synthesize(.init(pluginIdentifier: plugin.identifier,
                        nativeBundleIdentifiers: plugin.associatedBundleIdentifiers,
                        extendedBundleIdentifiers: plugin.extendedAssociatedBundleIdentifiers,
                        installedApplicationBundleIdentifiers: applications.map(\.bundleIdentifier),
                        policy: policy, hasOnlyBundlesPredicate: inspection.hasOnlyBundlesPredicate,
                        hasBundlesPredicate: inspection.hasBundlesPredicate,
                        originalFilterBundleIdentifiers: inspection.originalFilterBundleIdentifiers,
                        rewriteAuthorization: rewriteAuthorization))
                    let safeName = "\(Self.safeName(plugin.identifier))-\(index)-\(prepared.count).plist"
                    let output = stagingDirectory.appendingPathComponent(safeName)
                    let digests = try trustedAdapter.prepare(sourceURL: source,
                        enabledBundleIdentifiers: decision.enabledBundleIdentifiers, outputURL: output,
                        expectedSourceSHA256: inspection.sourceSHA256, trustedBaseline: baseline)
                    prepared.append(.init(pluginIdentifier: plugin.identifier, sourcePath: source.path,
                        destinationPath: source.path, stagedArtifactPath: output.path,
                        sourceSHA256: digests.sourceSHA256, outputSHA256: digests.outputSHA256,
                        enabledBundleIdentifiers: decision.enabledBundleIdentifiers,
                        excludedBundleIdentifiers: decision.excludedBundleIdentifiers))
                    diagnostics.append(contentsOf: decision.diagnostics)
                }
            }
        } catch {
            try? FileManager.default.removeItem(at: stagingDirectory)
            throw error
        }
        diagnostics.append("已为 \(selected.count) 个 Plugin 准备 \(prepared.count) 个静态 Filter 制品；不搬动 Dylib，不使用运行时拦截；目标 APP 完全退出后重新启动生效。")
        let report = FilterConfigurationPreparationReport(prepared: prepared, diagnostics: diagnostics)
        if let sharedDataPublisher {
            let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000))
            try await sharedDataPublisher.publish(kind: .filterConfiguration,
                entityID: "prepared:\(prepared.map(\.pluginIdentifier).sorted().joined(separator: ","))",
                revision: revision, value: report, sourceRecordIDs: prepared.map(\.pluginIdentifier),
                correlationID: "e5-filter-configuration-\(revision)")
        }
        return report
    }

    func markDeploymentPending(pluginIdentifiers: [String], generation: String) async throws {
        guard let e8FilterPolicyService else { throw CompatibilityConfigurationError.sourceChanged("E8 Filter policy owner service is unavailable") }
        try await e8FilterPolicyService.markPending(pluginIdentifiers: pluginIdentifiers, generation: generation)
    }

    func markDeploymentApplied(pluginIdentifiers: [String], generation: String, receipt: Data) async throws {
        guard let e8FilterPolicyService else { throw CompatibilityConfigurationError.sourceChanged("E8 Filter policy owner service is unavailable") }
        try await e8FilterPolicyService.markApplied(pluginIdentifiers: pluginIdentifiers, generation: generation, receipt: receipt)
    }

    func recordDeploymentFailure(pluginIdentifiers: [String], generation: String, message: String) async {
        try? await e8FilterPolicyService?.recordFailure(pluginIdentifiers: pluginIdentifiers, generation: generation, message: message)
    }

    func pendingDeploymentPluginIdentifiers() async throws -> [String] {
        guard let sharedInventoryReader, let e8FilterPolicyService else {
            throw CompatibilityConfigurationError.sourceChanged("E8 Filter policy owner service/shared reader is unavailable")
        }
        try await e8FilterPolicyService.publishCurrentState()
        let rows = try await sharedInventoryReader.read(SharedBusinessDataQuery(
            requester: .e5CompatibilityConfiguration, owner: .e8Inventory,
            kind: .inventoryFilterPolicyState, entityID: "current", includeHistory: true, limit: 10_000))
        guard let row = rows.first else { return [] }
        return try JSONDecoder.businessDataDecoder.decode(E8FilterPolicyStateProjection.self, from: row.payload).pendingPluginIdentifiers
    }

    private func readPublishedFilterBaseline(path: String) async throws -> FilterPolicyBaseline? {
        guard let sharedInventoryReader else {
            throw CompatibilityConfigurationError.sourceChanged("E8 Filter baseline shared reader is unavailable")
        }
        let rows = try await sharedInventoryReader.read(SharedBusinessDataQuery(
            requester: .e5CompatibilityConfiguration, owner: .e8Inventory,
            kind: .inventoryFilterPolicyBaseline,
            entityID: URL(fileURLWithPath: path).standardizedFileURL.path,
            includeHistory: true, limit: 10_000))
        guard let row = rows.first else { return nil }
        return try JSONDecoder.businessDataDecoder.decode(FilterPolicyBaseline.self, from: row.payload)
    }

    /// E5 consumes only E8's published snapshot. Missing/incomplete projections fail closed;
    /// E5 never falls back to direct E8 Repository reads.
    private func loadPublishedE8Snapshot() async throws -> (applications: [InventoryApplication], plugins: [InventoryPlugin], policy: InventoryInjectionPolicy)? {
        guard let sharedInventoryReader else { return nil }
        func records(_ kind: SharedBusinessRecordKind, entityID: String? = nil) async throws -> [SharedBusinessDataRecord] {
            try await sharedInventoryReader.read(SharedBusinessDataQuery(
                requester: .e5CompatibilityConfiguration, owner: .e8Inventory, kind: kind,
                entityID: entityID, includeHistory: true, limit: 10_000))
        }
        guard let markerRecord = try await records(.inventorySnapshot, entityID: "current").first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRecord.payload),
              marker.scanID == markerRecord.provenance.correlationID,
              marker.isAuthoritative, marker.isComplete else { return nil }
        let applicationRecords = try await records(.inventoryApplication)
            .filter { $0.provenance.correlationID == marker.scanID }
        let pluginRecords = try await records(.inventoryPlugin)
            .filter { $0.provenance.correlationID == marker.scanID }
        let componentRecords = try await records(.inventoryComponent)
            .filter { $0.provenance.correlationID == marker.scanID }
        let packageRecords = try await records(.inventoryPackage)
            .filter { $0.provenance.correlationID == marker.scanID }
        let policyRecords = try await records(.inventoryUserPolicy)
            .filter { $0.provenance.correlationID == marker.scanID }
        guard Set(applicationRecords.map(\.entityID)) == Set(marker.applicationIdentifiers),
              Set(pluginRecords.map(\.entityID)) == Set(marker.pluginIdentifiers),
              Set(componentRecords.map(\.entityID)) == Set(marker.componentIdentifiers),
              Set(packageRecords.map(\.entityID)) == Set(marker.packageIdentifiers),
              policyRecords.count == 1 else { return nil }
        let applications = try applicationRecords.map {
            try JSONDecoder.businessDataDecoder.decode(InventoryApplication.self, from: $0.payload)
        }
        let plugins = try pluginRecords.map {
            try JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: $0.payload)
        }
        let decodedComponentIDs = plugins.flatMap { $0.components.map(\.id) }
        guard Set(decodedComponentIDs) == Set(marker.componentIdentifiers) else { return nil }
        let policy = try JSONDecoder.businessDataDecoder.decode(InventoryInjectionPolicy.self,
            from: policyRecords[0].payload)
        return (applications, plugins, policy)
    }

    private static func safeName(_ value: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-_."))
        return String(value.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" })
    }
}

/// E6 publishes all Package Filter replacements as one transaction with compare-and-swap
/// source digests. Existing Dylib payloads and paths are never part of this deployment.
public struct CompatibilityConfigurationDeploymentCoordinator: Sendable {
    private let preparation: CompatibilityConfigurationService
    private let deployment: any E6PackageDeploymentUseCase

    public init(preparation: CompatibilityConfigurationService, deployment: any E6PackageDeploymentUseCase) {
        self.preparation = preparation; self.deployment = deployment
    }

    public func prepareAndDeploy(pluginIdentifier: String, stagingDirectory: URL) async throws -> (FilterConfigurationPreparationReport, E6DeploymentReceipt) {
        try await prepareAndDeploy(pluginIdentifiers: [pluginIdentifier], stagingDirectory: stagingDirectory)
    }

    public func prepareAndDeploy(pluginIdentifiers: [String], stagingDirectory: URL) async throws -> (FilterConfigurationPreparationReport, E6DeploymentReceipt) {
        let identifiers = Array(Set(pluginIdentifiers)).sorted()
        let generation = UUID().uuidString
        try await preparation.markDeploymentPending(pluginIdentifiers: identifiers, generation: generation)
        do {
            let report = try await preparation.prepare(pluginIdentifiers: identifiers, stagingDirectory: stagingDirectory)
            let operations = report.prepared.map { item in
                E6FileOperation(absoluteVerifiedDestination: item.destinationPath,
                    artifactReference: item.stagedArtifactPath, expectedSHA256: item.outputSHA256,
                    operationKind: .replaceExisting, expectedCurrentSHA256: item.sourceSHA256)
            }
            guard !operations.isEmpty else { throw CompatibilityConfigurationError.noFilterPlist("没有可部署的 Filter 操作") }
            let identity = identifiers.joined(separator: ",")
            let plan = E6DeploymentPlan(jobID: InstallJobID(), packageIdentity: "injection-filter-policy:\(identity)", operations: operations)
            let receipt = try await deployment.deploy(plan)
            let receiptData = try JSONEncoder().encode(receipt)
            try await preparation.markDeploymentApplied(pluginIdentifiers: identifiers, generation: generation, receipt: receiptData)
            return (report, receipt)
        } catch {
            await preparation.recordDeploymentFailure(pluginIdentifiers: identifiers, generation: generation,
                message: error.localizedDescription)
            throw error
        }
    }

    /// Replays durable pending desired-state deployments after inventory has been loaded.
    /// Reapplying is safe because every E6 operation uses source SHA-256 compare-and-swap.
    public func retryPending(stagingDirectory: URL) async throws -> (FilterConfigurationPreparationReport, E6DeploymentReceipt)? {
        let pending = try await preparation.pendingDeploymentPluginIdentifiers()
        guard !pending.isEmpty else { return nil }
        return try await prepareAndDeploy(pluginIdentifiers: pending, stagingDirectory: stagingDirectory)
    }
}
