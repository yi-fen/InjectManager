#if canImport(SwiftUI)
import SwiftUI
#if canImport(UIKit)
import UIKit
#endif

@MainActor
private final class InventoryPresentationStore: ObservableObject {
    @Published var applications: [InventoryApplication] = []
    @Published var plugins: [InventoryPlugin] = []
    @Published var managedPackages: [ManagedPackageRecord] = []
    @Published var dpkgPackages: [InventoryDPKGPackage] = []
    @Published var dpkgPackageScanMetadata: InventoryScanMetadata?
    @Published var inventorySnapshotIsComplete = false
    @Published var injectionPolicy = InventoryInjectionPolicy()
    @Published var isScanningInventory = false
    @Published var isSavingConfiguration = false
    @Published var applicationStatus = "尚未扫描应用"
    @Published var pluginStatus = "尚未扫描插件"
    @Published var scanWarnings: [String] = []
    @Published var inventoryScanComplete = true
    @Published var lastError: String?
    @Published var userSettings = UserSettings.defaults
    @Published var isSavingSettings = false
    @Published var recentJobs: [InstallJob] = []
    @Published var reconciliationReports: [CrossStoreReconciliationReport] = []
    @Published var recoveryStatus: String?
    @Published var packageActionStatus: String?
    @Published var inventoryBinaryEvidencePresentationByOwner: [String: [InventoryBinaryEvidencePresentation]] = [:]
    @Published var detailBinaryEvidence: [String: [InventoryBinaryEvidencePresentation]] = [:]
    @Published var isLoadingDetailEvidence = false
    @Published var injectionAnalysisStatus: String?
    private var detailEvidenceLoadsInFlight = Set<String>()
    private var detailEvidenceGeneration: UInt64 = 0
    let packageActions: PackageActionService?
    private let managedLifecycleWorkflow: ManagedPackageLifecycleWorkflow?
    private let installJobs: InstallJobOrchestrator?
    private let recoveryCoordinator: ManagedPackageRecoveryCoordinator?
    private var pluginsByBundleID: [String: [InventoryPlugin]] = [:]
    private var applicationsByBundleID: [String: InventoryApplication] = [:]
    private let service: InventoryManagementService?
    private var hasStartedEntryInventoryScan = false
    private let settingsService: UserSettingsService?
    private let configurationDeployment: CompatibilityConfigurationDeploymentCoordinator?
    private let configurationStagingDirectory: URL?
    init(service: InventoryManagementService?, settingsService: UserSettingsService?, configurationDeployment: CompatibilityConfigurationDeploymentCoordinator?, configurationStagingDirectory: URL?, packageActions: PackageActionService?, managedLifecycleWorkflow: ManagedPackageLifecycleWorkflow?, installJobs: InstallJobOrchestrator?, recoveryCoordinator: ManagedPackageRecoveryCoordinator?) {
        self.service = service
        self.settingsService = settingsService
        self.configurationDeployment = configurationDeployment
        self.configurationStagingDirectory = configurationStagingDirectory
        self.packageActions = packageActions
        self.managedLifecycleWorkflow = managedLifecycleWorkflow
        self.installJobs = installJobs
        self.recoveryCoordinator = recoveryCoordinator
    }

    func rejectJob(_ id: InstallJobID, code: String) async {
        guard let installJobs, var job = try? await installJobs.find(id) else { return }
        if job.state == .accepted { job = (try? await installJobs.apply(.inputIdentified, to: id)) ?? job }
        if job.state == .packageClassified || job.state == .inputIdentified {
            _ = try? await installJobs.apply(.rejected(code: code), to: id)
        }
        await loadRecentJobs()
    }
    func loadRecentJobs() async {
        guard let installJobs else { return }
        do { recentJobs = try await installJobs.recentJobs(limit: 100) }
        catch { lastError = "读取任务历史失败：\(error.localizedDescription)" }
    }
    func refreshReconciliation() async {
        guard let recoveryCoordinator else {
            recoveryStatus = "恢复协调器未配置；当前环境无法读取受信任的 Managed 注入目录。"
            reconciliationReports = []
            return
        }
        do {
            reconciliationReports = try await recoveryCoordinator.recoverAtStartup()
            await loadRecentJobs()
            recoveryStatus = reconciliationReports.isEmpty ? "没有新的待对账报告。" : "已刷新 \(reconciliationReports.count) 项对账报告。"
        } catch {
            recoveryStatus = "刷新对账报告失败：\(error.localizedDescription)"
        }
    }
    func resolveReconciliation(_ report: CrossStoreReconciliationReport, as resolution: ManagedRecoveryResolution) async {
        guard let recoveryCoordinator else { recoveryStatus = "恢复协调器未配置。"; return }
        do {
            try await recoveryCoordinator.resolve(journalID: report.journalID, as: resolution, userConfirmed: true)
            reconciliationReports.removeAll { $0.journalID == report.journalID }
            await loadRecentJobs()
            recoveryStatus = "事务 \(report.journalID) 已按重新验证的证据完成状态确认。"
        } catch {
            recoveryStatus = "对账操作未执行：\(error.localizedDescription)"
            await refreshReconciliation()
        }
    }
    func setPackageActionStatus(_ value: String?) { packageActionStatus = value }
    func uninstallDPKGPackage(_ package: InventoryDPKGPackage) async {
        do {
            guard let packageActions else { throw PackageActionError.localPackageNotHealthy }
            let job = try await packageActions.uninstall(local: package, userConfirmed: true)
            packageActionStatus = job.state == .completed ? "软件包已卸载。" : "卸载任务已提交，系统确认完成后会更新列表。"
            await load(); await loadRecentJobs()
        } catch {
            let message = "卸载未完成：\(error.localizedDescription)"
            packageActionStatus = message
            lastError = message
            await load()
            await loadRecentJobs()
        }
    }

    func uninstall(_ plugin: InventoryPlugin) async {
        do {
            switch plugin.ownership {
            case .injectManager:
                guard let managedLifecycleWorkflow, let package = managedPackage(for: plugin) else { throw PackageActionError.localPackageNotHealthy }
                let job = try await managedLifecycleWorkflow.uninstall(package: package, userConfirmed: true)
                packageActionStatus = job.state == .completed ? "插件包已卸载。" : "卸载任务尚未完成，请稍后刷新查看状态。"
            case .packageManager:
                guard let package = dpkgPackages.first(where: { $0.packageIdentifier.caseInsensitiveCompare(plugin.packageIdentifier ?? "") == .orderedSame && ($0.architecture == "all" || plugin.architecture == nil || $0.architecture.caseInsensitiveCompare(plugin.architecture ?? "") == .orderedSame) }), let packageActions else { throw PackageActionError.localPackageNotHealthy }
                let job = try await packageActions.uninstall(local: package, userConfirmed: true)
                packageActionStatus = job.state == .completed ? "软件包已卸载。" : "卸载任务已提交，系统确认完成后会更新列表。"
            case .unknown:
                throw PackageActionError.looseComponentUnsupported("Unknown 松散组件没有 DPKG/Managed 卸载回执，不能按包卸载；若已从文件系统删除，请下拉刷新，确认主组件不存在后会自动清理库存记录。")
            }
            await load()
            await loadRecentJobs()
        } catch {
            let message = "操作未完成：\(error.localizedDescription)"
            packageActionStatus = message
            lastError = message
            await load()
            await loadRecentJobs()
        }
    }

    private func deployEffectiveConfiguration(plugin: InventoryPlugin) async {
        guard let configurationDeployment, let configurationStagingDirectory else {
            lastError = "当前设备尚未准备好写入注入配置；开关选择已保留。"
            return
        }
        do {
            _ = try await configurationDeployment.prepareAndDeploy(pluginIdentifier: plugin.identifier,
                stagingDirectory: configurationStagingDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true))
        } catch {
            lastError = "开关选择已保存，但配置未写入。\n\(Self.userFacingConfigurationMessage(error))"
        }
    }

    private static func userFacingConfigurationMessage(_ error: Error) -> String {
        if let error = error as? CompatibilityConfigurationError {
            switch error {
            case .sourceChanged(let detail):
                if detail.contains("共享库存快照") || detail.contains("E8") {
                    return "应用库存尚未完成核验，请下拉刷新后重试。"
                }
                return "插件配置正在变化，请稍后重试。"
            case .noFilterPlist:
                return "该插件缺少可识别的 Filter 配置，暂不支持开关写入。"
            case .unknownOwnership, .unverifiedPlugin:
                return "插件归属或完整性尚未核验，暂不支持修改开关。"
            case .noSupportedAssociation:
                return "当前没有可写入配置的关联 App。"
            case .filterRewriteNotAuthorized:
                return "当前注入框架暂未获得自动改写该 Filter 的授权。"
            case .unsupportedFilterSchema:
                return "该插件使用了暂不支持的 Filter 规则。"
            }
        }
        let text = error.localizedDescription
        if text.contains("SharedBusinessData") || text.contains("共享库存快照") {
            return "应用库存尚未完成核验，请下拉刷新后重试。"
        }
        return text
    }

    func load() async {
        await loadRecentJobs()
        if let settingsService {
            do { userSettings = try await settingsService.load() }
            catch { lastError = "读取设置失败，已阻止使用临时默认策略：\(error.localizedDescription)" }
        }
        guard let service else { return }
        do {
            let result = try await service.load()
            applications = result.applications; plugins = result.plugins
            managedPackages = try await service.managedPackages()
            dpkgPackages = try await service.dpkgPackages()
            dpkgPackageScanMetadata = try await service.dpkgPackageScanMetadata()
            let completeness = try await service.inventorySnapshotCompleteness()
            inventorySnapshotIsComplete = completeness?.isAuthoritative == true && completeness?.isComplete == true
            injectionPolicy = try await service.injectionPolicy()
            rebuildIndexes()
            // Replay durable desired-state changes that were saved before an earlier
            // E6 failure. Inventory must be loaded first so the compiler has current IDs.
            if let configurationDeployment, let configurationStagingDirectory {
                // Startup replay is best-effort and must not present an E-domain diagnostic
                // on every launch. The next explicit switch action reports deployment failure.
                _ = try? await configurationDeployment.retryPending(
                    stagingDirectory: configurationStagingDirectory.appendingPathComponent("recovery-\(UUID().uuidString)", isDirectory: true))
            }
        } catch { lastError = "读取库存失败：\(error.localizedDescription)" }
    }
    func loadApplicationDetail(_ app: InventoryApplication) async {
        let key = "app:\(app.bundleIdentifier.lowercased())"
        guard detailBinaryEvidence[key] == nil, detailEvidenceLoadsInFlight.insert(key).inserted, let service else { return }
        let generation = detailEvidenceGeneration
        isLoadingDetailEvidence = true
        defer { detailEvidenceLoadsInFlight.remove(key); isLoadingDetailEvidence = !detailEvidenceLoadsInFlight.isEmpty }
        let records = await service.analyzeApplicationDetail(app)
        // A scan may have replaced the inventory while this request was suspended.
        // Never publish evidence against the previous inventory snapshot.
        guard generation == detailEvidenceGeneration else { return }
        detailBinaryEvidence[key] = records
    }
    func loadPluginDetail(_ plugin: InventoryPlugin) async {
        let key = "plugin:\(plugin.identifier.lowercased())"
        guard detailBinaryEvidence[key] == nil, detailEvidenceLoadsInFlight.insert(key).inserted, let service else { return }
        let generation = detailEvidenceGeneration
        isLoadingDetailEvidence = true
        defer { detailEvidenceLoadsInFlight.remove(key); isLoadingDetailEvidence = !detailEvidenceLoadsInFlight.isEmpty }
        let records = await service.analyzePluginDetail(plugin)
        guard generation == detailEvidenceGeneration else { return }
        detailBinaryEvidence[key] = records
    }
    func loadPackageDetail(_ packagePlugins: [InventoryPlugin]) async {
        guard let service else { return }
        let requested = packagePlugins.filter { detailBinaryEvidence["plugin:\($0.identifier.lowercased())"] == nil }
        guard !requested.isEmpty else { return }
        let keys = requested.map { "plugin:\($0.identifier.lowercased())" }
        guard keys.allSatisfy({ !detailEvidenceLoadsInFlight.contains($0) }) else { return }
        detailEvidenceLoadsInFlight.formUnion(keys)
        let generation = detailEvidenceGeneration
        isLoadingDetailEvidence = true
        defer { detailEvidenceLoadsInFlight.subtract(keys); isLoadingDetailEvidence = !detailEvidenceLoadsInFlight.isEmpty }
        let result = await service.analyzePackageDetail(requested)
        guard generation == detailEvidenceGeneration else { return }
        for (identifier, records) in result { detailBinaryEvidence["plugin:\(identifier)"] = records }
    }
    func prepareInjectionAnalysis(_ app: InventoryApplication) async {
        guard let service else { injectionAnalysisStatus = "分析服务未配置。"; return }
        injectionAnalysisStatus = "正在分析目标 App 与关联插件…"
        let records = await service.prepareInjectionAnalysis(application: app, candidates: plugins(for: app))
        let available = records.reduce(0) { $0 + $1.availableCapabilities.count }
        injectionAnalysisStatus = "分析完成：\(records.count) 个文件，\(available) 项能力信息。"
    }

    func scanOnSoftwareEntryIfNeeded() async {
        guard service != nil, !hasStartedEntryInventoryScan else { return }
        hasStartedEntryInventoryScan = true
        await scanInventory(trigger: .pageEntry)
    }
    func scanInventory(trigger: BinaryIntelligenceScanTrigger = .userRefresh) async {
        guard let service, !isScanningInventory else { return }
        isScanningInventory = true; defer { isScanningInventory = false }
        let progressText = "正在扫描…"
        applicationStatus = progressText
        pluginStatus = progressText
        do {
            let report = try await service.scanInventory(trigger: trigger); await load()
            detailEvidenceGeneration &+= 1
            inventoryBinaryEvidencePresentationByOwner = report.binaryEvidencePresentationByOwner
            detailBinaryEvidence.removeAll()
            scanWarnings = report.warnings
            inventoryScanComplete = report.isComplete
            applicationStatus = "已发现 \(report.applications.count) 个应用、\(report.plugins.count) 个插件、\(report.dpkgPackageCount) 个软件包。"
            pluginStatus = "已发现 \(report.plugins.count) 个插件。"
        } catch {
            scanWarnings = []
            let message = "扫描失败：\(error.localizedDescription)"
            applicationStatus = message
            pluginStatus = message
            lastError = message
        }
    }
    var visibleApplications: [InventoryApplication] {
        userSettings.applicationDisplay.showSystemApplications ? applications : applications.filter { !$0.isSystemApplication }
    }
    var inventorySummary: String {
        if isScanningInventory { return "正在扫描…" }
        return "共 \(applications.count) 个应用 · \(plugins.count) 个插件 · \(dpkgPackages.count) 个软件包"
    }
    func updateSettings(_ mutate: (inout UserSettings) -> Void) async {
        guard let settingsService else { lastError = "设置服务未初始化。"; return }
        isSavingSettings = true; defer { isSavingSettings = false }
        var updated = userSettings; mutate(&updated)
        do { try await settingsService.update(updated); userSettings = updated }
        catch { lastError = "保存设置失败：\(error.localizedDescription)" }
    }
    private func rebuildIndexes() {
        var pluginIndex: [String: [InventoryPlugin]] = [:]
        for plugin in plugins { for id in Set(plugin.associatedBundleIdentifiers + plugin.extendedAssociatedBundleIdentifiers) { pluginIndex[id.lowercased(), default: []].append(plugin) } }
        pluginsByBundleID = pluginIndex
        applicationsByBundleID = Dictionary(applications.map { ($0.bundleIdentifier.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
    }
    func plugins(for app: InventoryApplication) -> [InventoryPlugin] { pluginsByBundleID[app.bundleIdentifier.lowercased()] ?? [] }
    func applications(for plugin: InventoryPlugin) -> [InventoryApplication] {
        let ids = Set((plugin.associatedBundleIdentifiers + plugin.extendedAssociatedBundleIdentifiers).map { $0.lowercased() })
        return ids.compactMap { applicationsByBundleID[$0] }.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }
    func managedPackage(for plugin: InventoryPlugin) -> ManagedPackageRecord? {
        guard let id = plugin.managedPackageIdentifier else { return nil }
        return managedPackages.first { $0.managedPackageIdentifier == id }
    }
    func packagePlugins(for plugin: InventoryPlugin) -> [InventoryPlugin] {
        plugins.filter { $0.packageGroupIdentifier == plugin.packageGroupIdentifier }
    }
    func packageGlobalEnabled(_ plugins: [InventoryPlugin]) -> Bool {
        !plugins.isEmpty && plugins.allSatisfy { injectionPolicy.globalEnabled(pluginIdentifier: $0.identifier) }
    }
    func setPackageGlobal(_ value: Bool, plugins: [InventoryPlugin]) async {
        guard let service, !plugins.isEmpty else { return }
        isSavingConfiguration = true; defer { isSavingConfiguration = false }
        do {
            // The UI exposes one Package switch. Persist the same Package intent to
            // every Plugin identity contained by that Package; app overrides remain untouched.
            try await service.setPackageGlobalEnabled(value, pluginIdentifiers: plugins.map(\.identifier))
            injectionPolicy = try await service.injectionPolicy()
            guard let configurationDeployment, let configurationStagingDirectory else {
                lastError = "总开关选择已保留，但当前设备尚未准备好写入配置。"
                return
            }
            do {
                _ = try await configurationDeployment.prepareAndDeploy(pluginIdentifiers: plugins.map(\.identifier),
                    stagingDirectory: configurationStagingDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true))
            } catch {
                lastError = "总开关选择已保存，但配置未写入。\n\(Self.userFacingConfigurationMessage(error))"
            }
        } catch {
            lastError = "总开关未保存，请稍后重试。"
        }
    }
    func appEnabled(_ plugin: InventoryPlugin, app: InventoryApplication) -> Bool {
        injectionPolicy.effectiveEnabled(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier)
    }
    /// The APP switch edits the APP override intent, not the combined effective state.
    /// This keeps an APP-level allow visible while the Package master gate is OFF.
    func appPreferenceEnabled(_ plugin: InventoryPlugin, app: InventoryApplication) -> Bool {
        injectionPolicy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier) ?? true
    }
    func appPolicySummary(_ plugin: InventoryPlugin, app: InventoryApplication) -> String {
        if !injectionPolicy.globalEnabled(pluginIdentifier: plugin.identifier) {
            return "总开关关闭，应用设置暂不生效"
        }
        if let override = injectionPolicy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier) {
            return override ? "单独开启" : "单独关闭"
        }
        return "跟随总开关"
    }
    func hasAppOverride(_ plugin: InventoryPlugin, app: InventoryApplication) -> Bool { injectionPolicy.appOverride(pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier) != nil }

    func setAppOverride(_ value: Bool?, plugin: InventoryPlugin, app: InventoryApplication) async {
        guard let service else { return }; isSavingConfiguration = true; defer { isSavingConfiguration = false }
        do { try await service.setApplicationPluginEnabled(value, pluginIdentifier: plugin.identifier, bundleIdentifier: app.bundleIdentifier); injectionPolicy = try await service.injectionPolicy(); await deployEffectiveConfiguration(plugin: plugin) }
        catch { lastError = "App 开关未保存，请稍后重试。" }
    }
    func replaceExtended(_ selected: Set<String>, plugin: InventoryPlugin) async throws {
        guard let service else { throw InjectionConfigurationError.pluginNotFound(plugin.identifier) }
        try await service.replaceExtendedAssociations(selected, pluginIdentifier: plugin.identifier)
        // Refresh the shared APP + Plugin snapshot together. The APP list badge,
        // Package association count, and APP × Plugin controls all derive from these
        // same persisted relations rather than page-local copies.
        let loaded = try await service.load()
        applications = loaded.applications
        plugins = loaded.plugins
        injectionPolicy = try await service.injectionPolicy()
        rebuildIndexes()
        guard let refreshed = plugins.first(where: { $0.identifier == plugin.identifier }) else { return }
        if refreshed.ownership != .unknown {
            await deployEffectiveConfiguration(plugin: refreshed)
        }
    }
}

public struct InjectManagerRootView: View {
    @State private var selectedTab = 0
    @StateObject private var store: InventoryPresentationStore
    @State private var isImporting = false
    @State private var importMessage: String?
    @State private var pendingTargetBundleID: String?
    @State private var pendingManagedInstall: PreparedManagedPackageInstall?
    @State private var pendingManagedJobID: InstallJobID?
    @State private var pendingManagedUpdate: PreparedManagedPackageUpdate?
    @State private var pendingManagedPackageUpdate: ManagedPackageRecord?
    @State private var pendingManagedOperation: InstallJobOperation = .update
    @State private var pendingLocalDPKGOperation: InstallJobOperation?
    @State private var showManagedInstallConfirmation = false
    @State private var managedInstallConfirmationMessage = ""
    private let inputIntakeService: E1InputIntakeService?
    private let inputAnalysisService: E1PackageAnalysisService?
    private let debRoutingService: DEBRoutingPolicyService?
    private let debPayloadExtractor: DEBArchiveValidator?
    private let dpkgPathOwnershipInspector: DPKGFileOwnershipInspector?
    private let environmentProfileService: EnvironmentProfileService?
    private let e2PreflightWorkflow: E2PreflightWorkflow?
    private let e2ProductionEvidenceProvider: E2ProductionEvidenceProvider?
    private let managedPackageWorkflow: ManagedPackageInstallWorkflow?
    private let managedPackageLifecycleWorkflow: ManagedPackageLifecycleWorkflow?
    private let managedInjectionDirectory: URL?
    private let repositoryCatalog: (any RepositoryCatalogRepository)?
    private let e9CatalogPublisher: E9RepositoryCatalogPublisher?
    private let e9ManagedIdentityReader: E9ManagedPackageIdentityReader?
    private let onE9CatalogMutation: () async -> Void
    private let repositoryRefresh: RepositoryIndexRefreshService?
    private let repositoryDownloader: RepositoryPackageDownloadService?
    private let repositoryDownloadDirectory: URL?
    private let managedRepositoryUpdateWorkflow: ManagedRepositoryUpdateWorkflow?

    public init(inventoryService: InventoryManagementService? = nil, inputIntakeService: E1InputIntakeService? = nil,
                inputAnalysisService: E1PackageAnalysisService? = nil,
                debRoutingService: DEBRoutingPolicyService? = nil, debPayloadExtractor: DEBArchiveValidator? = nil,
                dpkgPathOwnershipInspector: DPKGFileOwnershipInspector? = nil,
                environmentProfileService: EnvironmentProfileService? = nil,
                e2PreflightWorkflow: E2PreflightWorkflow? = nil,
                e2ProductionEvidenceProvider: E2ProductionEvidenceProvider? = nil,
                configurationDeployment: CompatibilityConfigurationDeploymentCoordinator? = nil,
                configurationStagingDirectory: URL? = nil, userSettingsService: UserSettingsService? = nil,
                repositoryCatalog: (any RepositoryCatalogRepository)? = nil, repositoryRefresh: RepositoryIndexRefreshService? = nil,
                e9CatalogPublisher: E9RepositoryCatalogPublisher? = nil, e9ManagedIdentityReader: E9ManagedPackageIdentityReader? = nil,
                onE9CatalogMutation: @escaping () async -> Void = {},
                repositoryDownloader: RepositoryPackageDownloadService? = nil, repositoryDownloadDirectory: URL? = nil,
                managedRepositoryUpdateWorkflow: ManagedRepositoryUpdateWorkflow? = nil,
                managedPackageWorkflow: ManagedPackageInstallWorkflow? = nil, managedInjectionDirectory: URL? = nil,
                packageActions: PackageActionService? = nil, managedPackageLifecycleWorkflow: ManagedPackageLifecycleWorkflow? = nil,
                installJobs: InstallJobOrchestrator? = nil, recoveryCoordinator: ManagedPackageRecoveryCoordinator? = nil) {
        _store = StateObject(wrappedValue: InventoryPresentationStore(service: inventoryService, settingsService: userSettingsService,
            configurationDeployment: configurationDeployment, configurationStagingDirectory: configurationStagingDirectory,
            packageActions: packageActions, managedLifecycleWorkflow: managedPackageLifecycleWorkflow, installJobs: installJobs, recoveryCoordinator: recoveryCoordinator))
        self.inputIntakeService = inputIntakeService
        self.inputAnalysisService = inputAnalysisService
        self.debRoutingService = debRoutingService
        self.debPayloadExtractor = debPayloadExtractor
        self.dpkgPathOwnershipInspector = dpkgPathOwnershipInspector
        self.environmentProfileService = environmentProfileService
        self.e2PreflightWorkflow = e2PreflightWorkflow
        self.e2ProductionEvidenceProvider = e2ProductionEvidenceProvider
        self.managedPackageWorkflow = managedPackageWorkflow
        self.managedPackageLifecycleWorkflow = managedPackageLifecycleWorkflow
        self.managedInjectionDirectory = managedInjectionDirectory
        self.repositoryCatalog = repositoryCatalog
        self.e9CatalogPublisher = e9CatalogPublisher
        self.e9ManagedIdentityReader = e9ManagedIdentityReader
        self.onE9CatalogMutation = onE9CatalogMutation
        self.repositoryRefresh = repositoryRefresh
        self.repositoryDownloader = repositoryDownloader
        self.repositoryDownloadDirectory = repositoryDownloadDirectory
        self.managedRepositoryUpdateWorkflow = managedRepositoryUpdateWorkflow
    }
    public var body: some View {
        TabView(selection: $selectedTab) {
            NavigationView { ApplicationsInventoryPage(store: store, onImport: { target in pendingTargetBundleID = target; isImporting = true }) }
                .tabItem { Label("应用", systemImage: "app.badge") }.tag(0)
            NavigationView { PluginsInventoryPage(store: store, onManagedUpdate: { package, operation in
                pendingManagedPackageUpdate = package; pendingManagedOperation = operation; isImporting = true
            }, onRequestLocalDPKG: { operation in
                pendingTargetBundleID = nil
                pendingManagedPackageUpdate = nil
                pendingLocalDPKGOperation = operation
                isImporting = true
            }) }.tabItem { Label("插件", systemImage: "puzzlepiece.extension") }.tag(1)
            NavigationView { SourcesInventoryPage(store: store, catalog: repositoryCatalog, refreshService: repositoryRefresh,
                e9CatalogPublisher: e9CatalogPublisher, e9ManagedIdentityReader: e9ManagedIdentityReader,
                onCatalogMutation: onE9CatalogMutation,
                downloader: repositoryDownloader, downloadDirectory: repositoryDownloadDirectory,
                managedUpdateWorkflow: managedRepositoryUpdateWorkflow,
                onInstall: { url, package, operation in Task { await processInputURLs([url], target: nil, operation: operation, remotePackage: package, userConfirmed: true) } },
                onUninstall: { package in Task { await store.uninstallDPKGPackage(package) } }) }
                .tabItem { Label("软件源", systemImage: "shippingbox") }.tag(2)
            NavigationView { SettingsInventoryPage(store: store) }.tabItem { Label("设置", systemImage: "gearshape") }.tag(3)
        }
        .onAppear { Task { await store.load(); await store.scanOnSoftwareEntryIfNeeded(); await store.refreshReconciliation() } }
        .fileImporter(isPresented: $isImporting, allowedContentTypes: [.item, .folder], allowsMultipleSelection: true) { result in
            switch result {
            case .success(let urls):
                guard !urls.isEmpty else {
                    pendingTargetBundleID = nil
                    pendingManagedPackageUpdate = nil
                    pendingLocalDPKGOperation = nil
                    return
                }
                let target = pendingTargetBundleID
                let updatePackage = pendingManagedPackageUpdate
                let updateOperation = pendingManagedOperation
                let localDPKGOperation = pendingLocalDPKGOperation
                pendingManagedPackageUpdate = nil
                pendingLocalDPKGOperation = nil
                let operation = updatePackage != nil ? updateOperation : (localDPKGOperation ?? .install)
                Task { await processInputURLs(urls, target: target, operation: operation, userConfirmed: updatePackage == nil, managedPackageToUpdate: updatePackage) }
            case .failure(let error): importMessage = error.localizedDescription; pendingTargetBundleID = nil; pendingManagedPackageUpdate = nil; pendingLocalDPKGOperation = nil
            }
        }
        .confirmationDialog("确认安装 Managed 插件包？", isPresented: $showManagedInstallConfirmation, titleVisibility: .visible) {
            Button(pendingManagedUpdate == nil ? "确认安装" : (pendingManagedOperation == .reinstall ? "确认重新安装" : "确认更新")) {
                if let update = pendingManagedUpdate, let managedPackageLifecycleWorkflow {
                    Task {
                        do {
                            let job = try await managedPackageLifecycleWorkflow.update(package: update.package, newRecord: update.newRecord,
                                manifest: update.manifest, plan: update.plan, jobID: update.jobID, userConfirmed: true)
                            await store.load(); await store.loadRecentJobs()
                            store.setPackageActionStatus(job.state == .completed ? "插件包更新已完成。" : "操作尚未完成，请稍后刷新查看状态。")
                            importMessage = job.state == .completed ? "插件包更新已完成。" : "操作尚未完成，请稍后在任务记录中查看状态。"
                        } catch { store.setPackageActionStatus("插件包操作失败：\(error.localizedDescription)"); importMessage = error.localizedDescription; await store.loadRecentJobs() }
                        pendingManagedUpdate = nil; pendingManagedInstall = nil; pendingManagedJobID = nil
                    }
                } else if let prepared = pendingManagedInstall, let jobID = pendingManagedJobID, let managedPackageWorkflow {
                    Task {
                        do {
                            _ = try await managedPackageWorkflow.install(prepared, jobID: jobID, userConfirmed: true)
                            await store.load()
                            await store.refreshReconciliation()
                            importMessage = "插件包安装成功。"
                        } catch { importMessage = error.localizedDescription }
                        pendingManagedInstall = nil; pendingManagedJobID = nil; await store.loadRecentJobs()
                    }
                }
            }
            Button("取消", role: .cancel) {
                if let prepared = pendingManagedInstall {
                    importMessage = "已取消安装确认。\n\(prepared.manifest.managedPackageIdentifier) 尚未写入系统目录。"
                } else if let update = pendingManagedUpdate {
                    importMessage = "已取消更新，未修改插件文件。"
                }
                if let jobID = pendingManagedJobID, let managedPackageWorkflow { Task { try? await managedPackageWorkflow.cancel(jobID: jobID); await store.loadRecentJobs() } }
                pendingManagedInstall = nil; pendingManagedUpdate = nil; pendingManagedJobID = nil
            }
        } message: { Text(managedInstallConfirmationMessage) }
        .alert("输入处理结果", isPresented: Binding(get: { importMessage != nil }, set: { if !$0 { importMessage = nil } })) {
            Button("好", role: .cancel) { importMessage = nil }
        } message: { Text(importMessage ?? "") }
        .alert("操作提示", isPresented: Binding(get: { store.lastError != nil }, set: { if !$0 { store.lastError = nil } })) {
            Button("好", role: .cancel) { store.lastError = nil }
        } message: { Text(store.lastError ?? "") }
    }

    /// `conversionOutcomesBySourceSHA256` is the E2-to-Application seam. Until a real E2
    /// executor is integrated, callers leave it empty; absence means not attempted and must
    /// never be interpreted as `definitiveFailure`.
    @MainActor
    private func processInputURLs(_ urls: [URL], target: String?, operation: InstallJobOperation = .importPackage,
                                  remotePackage: RepositoryPackageRecord? = nil, userConfirmed: Bool = false,
                                  managedPackageToUpdate: ManagedPackageRecord? = nil,
                                  conversionOutcomesBySourceSHA256: [String: DEBConversionRouteOutcome] = [:]) async {
        guard let inputIntakeService else { importMessage = "E1 输入服务未初始化。"; pendingTargetBundleID = nil; return }
        var acceptedJobID: InstallJobID?
        do {
            let accepted = try await inputIntakeService.accept(urls, suggestedTargetBundleIdentifier: target, operation: operation,
                repositorySourceProvenance: remotePackage.map(E1RepositorySourceProvenance.init(repositoryPackage:)))
            acceptedJobID = accepted.job.id
            let targetLine = target.map { "建议目标：\($0)" } ?? "未预选目标 APP"
            if let inputAnalysisService {
                let analysis = try await inputAnalysisService.analyze(accepted, depth: .full)
                let summaries = analysis.inputs.map { item -> String in
                    if let deb = item.debEvidence {
                        return "\(item.stagedRelativePath)：DEB \(deb.integrity.rawValue) · \(deb.businessType.rawValue) · \(deb.layout.rawValue) · 组件 \(deb.components.count)"
                    }
                    return "\(item.stagedRelativePath)：\(item.businessType.rawValue) · 组件 \(item.components.count)"
                }.joined(separator: "\n")
                let pluginGroupSummary = analysis.pluginGroups.map { group in
                    "Plugin 候选：Dylib \(group.dylibPaths.count) · Filter Plist \(group.plistPaths.count) · \(group.pairingStatus.rawValue) · Targets \(group.filterTargetIdentifiers.joined(separator: ","))"
                }.joined(separator: "\n")
                let batchSummary = "E1 批次：\(analysis.batchComposition.rawValue) · 分类：\(analysis.businessType.rawValue) · 置信度：\(analysis.classificationConfidence.rawValue)"
                let completeSummary = [batchSummary, summaries, pluginGroupSummary].filter { !$0.isEmpty }.joined(separator: "\n")
                if analysis.batchComposition == .mixedInputs || analysis.batchComposition == .multipleArchives || analysis.batchComposition == .multipleDEBs {
                    await store.rejectJob(accepted.job.id, code: "E1_BATCH_COMPOSITION_REQUIRES_SPLIT")
                    importMessage = "当前选择包含不同输入类型或多个独立归档/DEB。E1 会保留全部识别证据，但一个 InstallJob 不合并多个独立 Package；请按单个 ZIP、单个 DEB 或同一组独立 Dylib/Filter Plist 重新选择。\n\(completeSummary)"
                    pendingTargetBundleID = nil
                    return
                }
                if analysis.inputs.contains(where: { $0.debEvidence != nil }) {
                    guard analysis.classificationConfidence == .decisive || analysis.classificationConfidence == .corroborating else {
                        await store.rejectJob(accepted.job.id, code: "E1_DEB_BUSINESS_CLASSIFICATION_UNRESOLVED")
                        importMessage = "E1 尚未获得足够证据确认 DEB 完整性或 Plugin/Software 业务分类；禁止自动进入 DPKG 或 Managed。请检查归档结构、Mach-O 证据及 Payload 组件后重新分析。\n\(completeSummary)"
                        pendingTargetBundleID = nil
                        return
                    }
                    guard analysis.inputs.count == 1, analysis.inputs.first?.debEvidence != nil else {
                        await store.rejectJob(accepted.job.id, code: "E1_MULTIPLE_PACKAGE_BATCH_REQUIRES_SPLIT")
                        importMessage = "一个安装任务只能对应一个 DEB Package。当前选择包含多个 DEB 或混合输入，E1 已完成识别但不会把多个 Package 合并路由。请拆分为独立批次。\n\(completeSummary)"
                        pendingTargetBundleID = nil
                        return
                    }
                    if managedPackageToUpdate != nil {
                        await store.rejectJob(accepted.job.id, code: "MANAGED_UPDATE_INPUT_NOT_SUPPORTED")
                        importMessage = "Managed Package 更新拒绝将 DEB 输入转交 DPKG。当前 Managed 原子替换只接受已支持的插件载荷格式；未执行卸载、覆盖或安装。"
                        pendingTargetBundleID = nil
                        return
                    }
                    guard let debRoutingService, let environmentProfileService else {
                        importMessage = "DEB 已完成 E1 预检，但 E7 环境画像或 DEB 路由服务未注入；未执行安装。\n任务：\(accepted.job.id.rawValue)\n\(completeSummary)"
                        pendingTargetBundleID = nil
                        return
                    }
                    let environment = try await environmentProfileService.profileAndPublish()
                    // E1 + E7 decide the lane first. E2 is consulted only for complete
                    // packages explicitly routed to conversion; compatible DPKG inputs and
                    // incomplete Managed candidates must not be re-analysed by E2.
                    let decisions = try await debRoutingService.decide(e1Result: analysis, environment: environment,
                        conversionOutcomesBySourceSHA256: conversionOutcomesBySourceSHA256)
                    var e2PreflightLines: [String] = []
                    if let e2PreflightWorkflow, let e2ProductionEvidenceProvider {
                        let deviceSnapshot = await environmentProfileService.deviceEnvironmentSnapshot()
                        let completeSources = analysis.inputs.compactMap(\.debEvidence).filter { $0.integrity == .complete }
                        for source in completeSources {
                            let sourceDigest = source.provenance.sourceSHA256
                            guard decisions.decisions.contains(where: {
                                $0.action == .convertWholeDEBWithE2 && $0.sourceSHA256?.caseInsensitiveCompare(sourceDigest ?? "") == .orderedSame
                            }) else { continue }
                            do {
                                let packageEvidence = e2ProductionEvidenceProvider.packageEvidence(manifest: accepted.manifest,
                                    analysis: analysis, source: source)
                                let binaryEvidence = try await e2ProductionEvidenceProvider.prepareBinaryEvidence(manifest: accepted.manifest,
                                    analysis: analysis, source: source)
                                let preflight = try await e2PreflightWorkflow.execute(taskIdentifier: accepted.job.id.rawValue,
                                    manifest: accepted.manifest, analysis: analysis, source: source, environment: deviceSnapshot,
                                    binaryEvidence: binaryEvidence, packageEvidence: packageEvidence)
                                let persisted = preflight.persistedEvidence == nil ? "未形成可持久化的完整预检证据" : "E2 预检证据已持久化"
                                e2PreflightLines.append("E2 非转换预检 / \(source.packageIdentifier ?? sourceDigest ?? "DEB")：\(preflight.assessment.status.rawValue) · \(persisted)\n\(preflight.assessment.diagnostics.joined(separator: "；"))")
                            } catch {
                                // E2 is advisory and non-mutating. It cannot change E1/E7's
                                // lane decision or be misreported as an actual conversion failure.
                                e2PreflightLines.append("E2 非转换预检失败：\(error.localizedDescription)。未执行转换，也未改变 E1/E7 路由。")
                            }
                        }
                    }
                    let decisionLines = decisions.decisions.map { decision in
                        "\(decision.businessType.rawValue) / \(decision.integrity.rawValue) → \(decision.action.rawValue) · \(decision.reason.rawValue)\n\(decision.diagnostics.joined(separator: "；"))"
                    }
                    let routeLines = (e2PreflightLines + decisionLines).joined(separator: "\n\n")
                    let routeDecision = decisions.decisions.first(where: { $0.jobIdentifier == accepted.job.id.rawValue })
                    if remotePackage == nil, userConfirmed, let packageActions = store.packageActions,
                       let decision = routeDecision,
                       decision.installationOwner == .dpkgPackage,
                       (decision.action == .installOriginalWithDPKG || decision.action == .installConvertedDEBWithDPKG),
                       let debEvidence = analysis.inputs.compactMap(\.debEvidence).first {
                        let relativePath = analysis.inputs.first(where: { $0.debEvidence != nil })?.stagedRelativePath
                            ?? accepted.manifest.files.first?.relativePath ?? ""
                        let stagedDEB = accepted.stagedDirectory.appendingPathComponent(relativePath)
                        let job = try await packageActions.installLocal(evidence: debEvidence, decision: decision,
                            stagedDEB: stagedDEB, userConfirmed: true, operation: operation)
                        await store.load(); await store.loadRecentJobs()
                        store.setPackageActionStatus("\(debEvidence.packageIdentifier ?? "Local DEB") · local DPKG · \(job.state.rawValue) · Job \(job.id.rawValue)")
                        importMessage = "本地完整 DEB 已交由系统 DPKG 执行。\nPackage：\(debEvidence.packageIdentifier ?? "未知") · \(debEvidence.version ?? "未知")\n任务：\(job.id.rawValue)\n状态：\(job.state.rawValue)\n\n\(routeLines)"
                    } else if let remotePackage, userConfirmed, let packageActions = store.packageActions,
                       let decision = routeDecision, decision.installationOwner == .dpkgPackage {
                        let job: InstallJob
                        let stagedDEB = accepted.stagedDirectory.appendingPathComponent(analysis.inputs.first(where: { $0.debEvidence != nil })?.stagedRelativePath ?? accepted.manifest.files.first?.relativePath ?? "")
                        switch operation {
                        case .install:
                            job = try await packageActions.install(remote: remotePackage, decision: decision, downloadedDEB: stagedDEB, userConfirmed: true)
                        case .update:
                            guard let local = store.dpkgPackages.first(where: { $0.packageIdentifier.caseInsensitiveCompare(remotePackage.packageIdentifier) == .orderedSame }) else { throw PackageActionError.identityMismatch }
                            job = try await packageActions.update(remote: remotePackage, local: local, decision: decision, downloadedDEB: stagedDEB, userConfirmed: true)
                        case .reinstall:
                            guard let local = store.dpkgPackages.first(where: { $0.packageIdentifier.caseInsensitiveCompare(remotePackage.packageIdentifier) == .orderedSame }) else { throw PackageActionError.identityMismatch }
                            job = try await packageActions.reinstall(remote: remotePackage, local: local, decision: decision, downloadedDEB: stagedDEB, userConfirmed: true)
                        default: throw PackageActionError.routingDecisionRejected
                        }
                        await store.load(); await store.loadRecentJobs()
                        store.setPackageActionStatus("\(remotePackage.packageIdentifier) · \(operation.rawValue) · \(job.state.rawValue) · Job \(job.id.rawValue)")
                        importMessage = "Package 操作已执行。\n\(remotePackage.packageIdentifier) · \(remotePackage.version)\n任务：\(job.id.rawValue)\n状态：\(job.state.rawValue)\n\n\(routeLines)"
                    } else if remotePackage == nil, userConfirmed,
                              let decision = routeDecision, decision.action == .managedPackageAdmissionRequired,
                              let debEvidence = analysis.inputs.compactMap(\.debEvidence).first,
                              let debPayloadExtractor, let dpkgPathOwnershipInspector,
                              let managedPackageWorkflow, let managedInjectionDirectory {
                        let conversionOutcome = debEvidence.provenance.sourceSHA256.flatMap { conversionOutcomesBySourceSHA256[$0] } ?? .notAttempted
                        let directIncompletePlugin = debEvidence.integrity == .incompleteUsable && conversionOutcome == .notAttempted
                        let completePluginConversionFallback = debEvidence.integrity == .complete && conversionOutcome == .definitiveFailure
                        guard debEvidence.businessType == .plugin,
                              directIncompletePlugin || completePluginConversionFallback else {
                            await store.rejectJob(accepted.job.id, code: "LOCAL_PLUGIN_DEB_MANAGED_ROUTE_NOT_CONFIRMED")
                            importMessage = "本地插件 DEB 未满足非完整插件直达 Managed，或完整 DEB 经 E2 明确失败的条件。\n\(routeLines)"
                            pendingTargetBundleID = nil
                            return
                        }
                        let sourceURL = accepted.stagedDirectory.appendingPathComponent(analysis.inputs.first(where: { $0.debEvidence != nil })?.stagedRelativePath ?? "")
                        let payloadRoot = accepted.stagedDirectory.appendingPathComponent(".managed-local-deb-payload-\(UUID().uuidString)", isDirectory: true)
                        let extraction = try await debPayloadExtractor.extractVerifiedPluginPayload(from: sourceURL,
                            expectedEvidence: debEvidence, to: payloadRoot)
                        let preparation = try await managedPackageWorkflow.prepareLocalPluginDEB(intake: accepted,
                            evidence: debEvidence, extraction: extraction, injectionDirectory: managedInjectionDirectory,
                            conversionOutcome: conversionOutcome)
                        guard let prepared = preparation.preparedInstall else {
                            if preparation.route == .nonGreenRequired {
                                importMessage = "本地插件 DEB 已进入 Managed Production Path。\n任务：\(accepted.job.id.rawValue)\n复用 E1 已完成分析组件：\(analysis.components.count)\n\(preparation.diagnostics.joined(separator: "\n"))\n\n当前 E3/E4 决策与 E5 Plist 生成/预览/提交尚未接入，不会自动安装。\n\(routeLines)"
                            } else {
                                await store.rejectJob(accepted.job.id, code: "LOCAL_PLUGIN_DEB_MANAGED_PREPARATION_REJECTED")
                                importMessage = "本地完整插件 DEB 未通过 Managed 载荷准备。\n\(preparation.diagnostics.joined(separator: "\n"))\n\n\(routeLines)"
                            }
                            pendingTargetBundleID = nil
                            return
                        }
                        let ownership = await dpkgPathOwnershipInspector.inspect(
                            paths: prepared.plan.operations.map(\.destinationPath), environment: environment.environment)
                        let destinationRoot = managedInjectionDirectory.standardizedFileURL.path
                        let pathsSupported = prepared.plan.operations.allSatisfy { operation in
                            let path = URL(fileURLWithPath: operation.destinationPath).standardizedFileURL
                            return path.deletingLastPathComponent().path == destinationRoot &&
                                path.lastPathComponent == URL(fileURLWithPath: path.lastPathComponent).lastPathComponent
                        }
                        guard ownership.isClear, pathsSupported else {
                            await store.rejectJob(accepted.job.id, code: "LOCAL_PLUGIN_DEB_MANAGED_ADMISSION_REJECTED")
                            importMessage = "本地插件 DEB 未通过目标路径/DPKG 文件归属检查；未执行 Managed 安装。\n\(ownership.diagnostics.joined(separator: "\n"))"
                            pendingTargetBundleID = nil
                            return
                        }
                        pendingManagedInstall = prepared; pendingManagedUpdate = nil; pendingManagedJobID = accepted.job.id
                        pendingManagedOperation = .install
                        managedInstallConfirmationMessage = "本地\(directIncompletePlugin ? "非完整插件 DEB · Managed 自身安装" : "完整插件 DEB · E2 明确失败后 Managed 回退")\nGreen Path · Plist 来源：\(prepared.plistProvenance == .native ? "Native" : "InjectManagerGenerated")\n\(prepared.manifest.managedPackageIdentifier)\n组件数：\(prepared.manifest.components.count)\nDPKG 文件归属：\(ownership.state.rawValue)\n\(preparation.diagnostics.joined(separator: "\n"))"
                        showManagedInstallConfirmation = true
                        importMessage = "本地插件 DEB 已通过 Managed 准入，等待用户确认 E6 部署。\n\(routeLines)"
                    } else if let remotePackage, userConfirmed,
                              let decision = routeDecision, decision.action == .managedPackageAdmissionRequired,
                              let debEvidence = analysis.inputs.compactMap(\.debEvidence).first,
                              let debPayloadExtractor, let dpkgPathOwnershipInspector,
                              let managedPackageWorkflow, let managedInjectionDirectory {
                        guard remotePackage.trust == .authenticated,
                              let source = accepted.manifest.repositorySourceProvenance,
                              source.matchesManagedFallback(debEvidence) else {
                            await store.rejectJob(accepted.job.id, code: "REMOTE_MANAGED_DEB_SOURCE_IDENTITY_MISMATCH")
                            importMessage = "远程 DEB 与已认证软件源索引的 SHA256/大小/包身份不匹配；拒绝 Managed 接管。\n\(routeLines)"
                            pendingTargetBundleID = nil
                            return
                        }
                        let payloadRoot = accepted.stagedDirectory.appendingPathComponent(".managed-deb-payload-\(UUID().uuidString)", isDirectory: true)
                        let conversionOutcome = debEvidence.provenance.sourceSHA256.flatMap { conversionOutcomesBySourceSHA256[$0] } ?? .notAttempted
                        let extraction = try await debPayloadExtractor.extractVerifiedPluginPayload(from: accepted.stagedDirectory.appendingPathComponent(analysis.inputs.first(where: { $0.debEvidence != nil })?.stagedRelativePath ?? ""),
                            expectedEvidence: debEvidence, to: payloadRoot)
                        let preparation = try await managedPackageWorkflow.prepareRepositoryPluginDEB(intake: accepted,
                            repositoryPackage: remotePackage, evidence: debEvidence, extraction: extraction,
                            injectionDirectory: managedInjectionDirectory, conversionOutcome: conversionOutcome)
                        guard let prepared = preparation.preparedInstall else {
                            if preparation.route == .nonGreenRequired {
                                importMessage = "远程插件 DEB 已进入 Managed Production Path。\n任务：\(accepted.job.id.rawValue)\n复用 E1 已完成分析组件：\(analysis.components.count)\n\(preparation.diagnostics.joined(separator: "\n"))\n\n当前 E3/E4 决策与 E5 Plist 生成/预览/提交尚未接入，不会自动安装。\n\(routeLines)"
                            } else {
                                await store.rejectJob(accepted.job.id, code: "REMOTE_MANAGED_DEB_PREPARATION_REJECTED")
                                importMessage = "远程插件 DEB 未通过 Managed 载荷准备。\n\(preparation.diagnostics.joined(separator: "\n"))\n\n\(routeLines)"
                            }
                            pendingTargetBundleID = nil
                            return
                        }
                        let ownership = await dpkgPathOwnershipInspector.inspect(
                            paths: prepared.plan.operations.map(\.destinationPath), environment: environment.environment)
                        let destinationRoot = managedInjectionDirectory.standardizedFileURL.path
                        let pathsSupported = prepared.plan.operations.allSatisfy { operation in
                            let path = URL(fileURLWithPath: operation.destinationPath).standardizedFileURL
                            return path.deletingLastPathComponent().path == destinationRoot &&
                                path.lastPathComponent == URL(fileURLWithPath: path.lastPathComponent).lastPathComponent
                        }
                        let packagePayloadOnly = extraction.components.allSatisfy {
                            $0.kind == .directory || $0.kind == .dynamicLibrary || $0.kind == .filterPlist
                        } && !debEvidence.semanticFindings.contains(where: { $0.hasPrefix("maintainer-script:") })
                        let admission = ManagedPackageAdmissionEvidence(
                            pluginIdentityConfirmed: remotePackage.trust == .authenticated && source.matchesManagedFallback(debEvidence) && debEvidence.businessType == .plugin,
                            payloadReadable: extraction.extractedByteCount > 0 && !extraction.components.isEmpty,
                            componentManifestComplete: prepared.manifest.components.count == prepared.plan.operations.count &&
                                prepared.manifest.components.allSatisfy { component in prepared.plan.operations.contains(where: { $0.destinationPath == component.destinationPath && $0.expectedSHA256 == component.sha256 }) },
                            deploymentPathsSupported: pathsSupported,
                            noDPKGFileOwnershipConflict: ownership.isClear,
                            lifecycleAndRollbackSupported: prepared.plan.operations.count == prepared.manifest.components.count,
                            packageLevelPluginOnlyConfirmed: packagePayloadOnly,
                            diagnostics: ownership.diagnostics + preparation.diagnostics)
                        let finalDecision = try await debRoutingService.decide(jobIdentifier: accepted.job.id.rawValue,
                            evidence: debEvidence, environment: environment, conversionOutcome: conversionOutcome,
                            managedAdmission: admission)
                        if finalDecision.action == .managedPackageInstallCandidate {
                            try await managedPackageWorkflow.markRepositoryManagedInstallPrepared(jobID: accepted.job.id)
                            pendingManagedInstall = prepared; pendingManagedUpdate = nil; pendingManagedJobID = accepted.job.id
                            pendingManagedOperation = .install
                            managedInstallConfirmationMessage = "Repository-backed Managed Plugin · \(remotePackage.packageIdentifier)\nDebian Version：\(remotePackage.version)\nArchitecture：\(remotePackage.architecture)\nRepository：\(remotePackage.repositoryName) / \(remotePackage.component)\nPlist Provenance：\(prepared.plistProvenance == .native ? "Native" : "InjectManagerGenerated")\nDylib/Plist 组件：\(prepared.manifest.components.count)\nDPKG 文件归属检查：\(ownership.state.rawValue)\n\(preparation.diagnostics.joined(separator: "\n"))"
                            showManagedInstallConfirmation = true
                            importMessage = "远程插件 DEB 已通过 Managed 准入，等待用户确认 E6 部署。\n\(finalDecision.diagnostics.joined(separator: "\n"))"
                        } else {
                            await store.rejectJob(accepted.job.id, code: "REMOTE_MANAGED_DEB_ADMISSION_REJECTED")
                            importMessage = "远程插件 DEB 未通过 Managed 安装准入。\n\(finalDecision.diagnostics.joined(separator: "\n"))\nDPKG 文件所有权：\(ownership.state.rawValue)\n\(ownership.diagnostics.joined(separator: "\n"))"
                        }
                    } else {
                        await store.rejectJob(accepted.job.id, code: routeDecision?.action == .convertWholeDEBWithE2 ? "E2_CONVERSION_EXECUTOR_REQUIRED" : "REMOTE_PACKAGE_ACTION_NOT_EXECUTABLE")
                        let routeNote = routeDecision?.action == .convertWholeDEBWithE2
                            ? "该完整 DEB 需要先由 E2 执行转换；当前版本尚无可执行转换 Adapter，不能伪造 definitiveFailure，也不会提前转 Managed。"
                            : "当前路由未授权 DPKG 或 Managed 安装；未执行系统写入。"
                        importMessage = "E1 DEB 识别与 E7 环境评估完成。\n任务：\(accepted.job.id.rawValue)\n\(targetLine)\n\(completeSummary)\n\n安装路由决策：\n\(routeLines)\n\n\(routeNote)"
                    }
                    pendingTargetBundleID = nil
                    return
                }
                if let managedPackageWorkflow, let managedInjectionDirectory,
                   (analysis.businessType == .plugin || (analysis.businessType == .unknown && analysis.components.contains { $0.kind == .dynamicLibrary || $0.kind == .machO })) {
                    let outcome = managedPackageToUpdate == nil
                        ? try await managedPackageWorkflow.prepare(intake: accepted, analysis: analysis, injectionDirectory: managedInjectionDirectory)
                        : try await managedPackageWorkflow.prepareForUpdate(intake: accepted, analysis: analysis, injectionDirectory: managedInjectionDirectory)
                    if let prepared = outcome.preparedInstall {
                        if let existingPackage = managedPackageToUpdate {
                            guard operation == .update || operation == .reinstall, let managedPackageLifecycleWorkflow else {
                                throw ManagedPackageLifecycleWorkflowError.updateJobUnavailable
                            }
                            let update = try await managedPackageLifecycleWorkflow.prepareUpdate(prepared, package: existingPackage, jobID: accepted.job.id)
                            pendingManagedUpdate = update; pendingManagedInstall = nil; pendingManagedJobID = accepted.job.id
                            managedInstallConfirmationMessage = "Managed Package\(operation == .reinstall ? " 重新安装" : " 更新") · Green Path\n原 Package：\(existingPackage.managedPackageIdentifier)\n原 Receipt：\(existingPackage.receiptIdentifier)\n新 Manifest：\(update.manifest.manifestIdentifier)\n组件数：\(update.manifest.components.count)\n\(prepared.diagnostics.joined(separator: "\n"))\n\n仅允许原 Receipt 覆盖、目标路径集合不变且所有文件 SHA-256 匹配的原子替换。"
                        } else {
                            pendingManagedInstall = prepared; pendingManagedUpdate = nil; pendingManagedJobID = accepted.job.id
                            managedInstallConfirmationMessage = "Green Path · Plist 来源：\(prepared.plistProvenance == .native ? "原生/未标记" : "InjectManager 自身生成")\n\(prepared.manifest.managedPackageIdentifier)\n组件数：\(prepared.manifest.components.count)\n\(prepared.diagnostics.joined(separator: "\n"))"
                        }
                        showManagedInstallConfirmation = true
                    } else if managedPackageToUpdate != nil {
                        await store.rejectJob(accepted.job.id, code: "MANAGED_UPDATE_REQUIRES_GREEN_PATH")
                        importMessage = "Managed Package 更新未通过当前 Green Path 准入。\n任务：\(accepted.job.id.rawValue)\n\(outcome.diagnostics.joined(separator: "\n"))\n未执行文件替换，原 Managed Package 保持不变。"
                    } else if outcome.route == .nonGreenRequired {
                        importMessage = "绿色通道未通过，已转入 Non-Green 业务决策等待。\n任务：\(accepted.job.id.rawValue)\n\(targetLine)\n复用 E1 已完成分析组件：\(analysis.components.count)\n\(outcome.diagnostics.joined(separator: "\n"))\n\n当前版本尚未接入完整 E3/E4 业务决策及 F5 Plist 生成/预览/提交，因此不会自动安装。"
                    } else {
                        importMessage = "输入未通过 Managed Package 准入。\n任务：\(accepted.job.id.rawValue)\n\(outcome.diagnostics.joined(separator: "\n"))\n未执行安装。"
                    }
                } else if managedPackageToUpdate != nil {
                    await store.rejectJob(accepted.job.id, code: "MANAGED_UPDATE_INPUT_NOT_PLUGIN")
                    importMessage = "Managed Package 更新输入未被识别为插件载荷。\n任务：\(accepted.job.id.rawValue)\n批次类型：\(analysis.businessType.rawValue)\n原 Managed Package 未修改。"
                } else {
                    importMessage = "E1 安装预检完成。\n任务：\(accepted.job.id.rawValue)\n\(targetLine)\n批次类型：\(analysis.businessType.rawValue) · 组件 \(analysis.components.count)\n\(completeSummary)\n未发现可用的已验证 Persona99 注入目录或当前不是纯插件输入；未执行安装。"
                }
            } else {
                if managedPackageToUpdate != nil {
                    await store.rejectJob(accepted.job.id, code: "MANAGED_UPDATE_ANALYSIS_UNAVAILABLE")
                }
                importMessage = "E1 已识别并安全暂存 \(accepted.manifest.files.count) 个文件。\n任务：\(accepted.job.id.rawValue)\n\(targetLine)\n输入分析服务未注入；尚未执行分析或安装。"
            }
        } catch {
            if managedPackageToUpdate != nil, let acceptedJobID {
                await store.rejectJob(acceptedJobID, code: "MANAGED_UPDATE_PREPARATION_FAILED")
            }
            importMessage = error.localizedDescription
        }
        pendingTargetBundleID = nil
    }
}

@MainActor
private enum ApplicationIconCache {
    static let images = NSCache<NSString, UIImage>()
}

private struct ApplicationIconView: View {
    let app: InventoryApplication
    var size: CGFloat = 38
    @State private var image: UIImage?

    private var cacheKey: NSString {
        [app.bundleIdentifier, app.iconPath ?? "", app.iconAssetName ?? "", app.bundlePath].joined(separator: "|") as NSString
    }

    var body: some View {
        Group {
            if let image {
                Image(uiImage: image)
                    .resizable()
                    .scaledToFill()
            } else {
                ZStack {
                    RoundedRectangle(cornerRadius: size * 0.22, style: .continuous)
                        .fill(Color.secondary.opacity(0.14))
                    Image(systemName: "app")
                        .font(.system(size: size * 0.42))
                        .foregroundColor(.secondary)
                }
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous).stroke(Color.primary.opacity(0.08), lineWidth: 0.5))
        .task(id: cacheKey as String) { await loadIcon() }
    }

    private func loadIcon() async {
        let key = cacheKey
        if let cached = ApplicationIconCache.images.object(forKey: key) {
            image = cached
            return
        }

        var loaded: UIImage?

        // LaunchServices/SpringBoard icon lookup is an undocumented runtime SPI. It is the
        // only system route that can resolve modern compressed app-icon asset catalogs for
        // other installed bundles. Resolve the IMP dynamically and degrade to file/Bundle.
        if !Task.isCancelled {
            loaded = Self.runtimeApplicationIcon(bundleIdentifier: app.bundleIdentifier)
        }

        if loaded == nil, let iconPath = app.iconPath {
            let data = await Task.detached(priority: .low) { try? Data(contentsOf: URL(fileURLWithPath: iconPath)) }.value
            if !Task.isCancelled, let data { loaded = UIImage(data: data) }
        }

        if loaded == nil, !Task.isCancelled {
            let bundle = Bundle(path: app.bundlePath)
            let assetNames = [app.iconAssetName, "AppIcon"].compactMap { $0 }.filter { !$0.isEmpty }
            for name in assetNames {
                if let candidate = UIImage(named: name, in: bundle, compatibleWith: nil) {
                    loaded = candidate
                    break
                }
            }
        }

        guard !Task.isCancelled else { return }
        if let loaded {
            ApplicationIconCache.images.setObject(loaded, forKey: key)
            image = loaded
        }
    }

    private static func runtimeApplicationIcon(bundleIdentifier: String) -> UIImage? {
        let selector = NSSelectorFromString("_applicationIconImageForBundleIdentifier:format:scale:")
        guard let method = class_getClassMethod(UIImage.self, selector) else { return nil }
        let implementation = method_getImplementation(method)
        typealias IconFunction = @convention(c) (AnyClass, Selector, NSString, Int, CGFloat) -> UIImage?
        let function = unsafeBitCast(implementation, to: IconFunction.self)
        let scale = UIScreen.main.scale
        // Historical callers use format 0; iOS 17-era runtime references use 10 on phone
        // idiom and 8 on pad. Try known formats without linking a private framework.
        let formats = UIDevice.current.userInterfaceIdiom == .pad ? [8, 0, 10] : [10, 0, 8]
        for format in formats {
            if let image = function(UIImage.self, selector, bundleIdentifier as NSString, format, scale) {
                return image
            }
        }
        return nil
    }
}

private struct ApplicationsInventoryPage: View {
    @ObservedObject var store: InventoryPresentationStore
    let onImport: (String?) -> Void
    @State private var query = ""
    @State private var onlyAssociated = false
    private var filteredApplications: [InventoryApplication] {
        store.visibleApplications.filter { app in
            if onlyAssociated, store.plugins(for: app).isEmpty { return false }
            guard !query.isEmpty else { return true }
            return app.displayName.localizedCaseInsensitiveContains(query) || app.bundleIdentifier.localizedCaseInsensitiveContains(query)
        }
    }
    var body: some View {
        List {
            InventorySearchField(text: $query, prompt: "搜索应用")
            Section {
                HStack { Label("应用库存", systemImage: "app.badge"); Spacer(); Text("\(store.applications.count)").font(.title3.monospacedDigit()) }
                Text(store.inventorySummary).font(.footnote).foregroundColor(.secondary)
                if !store.inventoryScanComplete || !store.scanWarnings.isEmpty {
                    DisclosureGroup("部分目录未能读取（\(store.scanWarnings.count)）") {
                        ForEach(Array(store.scanWarnings.enumerated()), id: \.offset) { _, warning in
                            Text(warning).font(.caption2).foregroundColor(.secondary).textSelection(.enabled)
                        }
                    }.font(.footnote)
                }
            }
            if filteredApplications.isEmpty {
                Text(onlyAssociated ? "当前没有关联插件的应用。" : (query.isEmpty ? "暂无应用。" : "没有匹配的应用。")).foregroundColor(.secondary)
            } else {
                Section(onlyAssociated ? "有关联插件的应用" : "已发现应用") {
                    ForEach(filteredApplications) { app in
                        NavigationLink {
                            ApplicationInventoryDetail(app: app, store: store, onImport: { onImport(app.bundleIdentifier) })
                        } label: {
                            HStack(alignment: .top, spacing: 12) {
                                ApplicationIconView(app: app, size: 42)
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack { Text(app.displayName).font(.headline); Spacer(); if app.isSystemApplication { Text("系统").font(.caption2).foregroundColor(.secondary) } }
                                    Text(app.bundleIdentifier).font(.caption).foregroundColor(.secondary).lineLimit(1)
                                    HStack { Text(app.version ?? "版本未知"); Text("·"); if !store.plugins(for: app).isEmpty { Image(systemName: "puzzlepiece.extension").accessibilityLabel("已关联插件") }; Text("关联插件 \(store.plugins(for: app).count)"); Spacer(); Text(app.isVerified ? "已核验" : "待核验") }.font(.caption2).foregroundColor(.secondary)
                                }.padding(.vertical, 3)
                            }
                        }
                    }
                }
            }
        }.listStyle(.insetGrouped).navigationTitle("应用")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button { onlyAssociated.toggle() } label: {
                        Image(systemName: onlyAssociated
                              ? "line.3.horizontal.decrease.circle.fill"
                              : "line.3.horizontal.decrease.circle")
                    }
                    .accessibilityLabel(onlyAssociated ? "显示全部应用" : "只显示有关联插件的应用")
                    Button { Task { await store.scanInventory() } } label: { Image(systemName: "arrow.clockwise") }.disabled(store.isScanningInventory)
                }
            }
            .refreshable { await store.scanInventory() }
    }
}

private struct ApplicationInventoryDetail: View {
    let app: InventoryApplication
    @ObservedObject var store: InventoryPresentationStore
    let onImport: () -> Void
    private var currentPlugins: [InventoryPlugin] { store.plugins(for: app) }
    private static func pluginMetaLine(_ plugin: InventoryPlugin, app: InventoryApplication, policy: String) -> String {
        let owner = plugin.ownership == .unknown ? "本地组件" : (plugin.packageIdentifier ?? plugin.identifier)
        let relation = plugin.associatedBundleIdentifiers.contains {
            $0.caseInsensitiveCompare(app.bundleIdentifier) == .orderedSame
        } ? "原生关联" : "扩展关联"
        return "\(owner) · \(relation) · \(policy)"
    }
    var body: some View {
        List {
            Section {
                HStack(spacing: 12) {
                    ApplicationIconView(app: app, size: 52)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(app.displayName).font(.headline)
                        Text(app.bundleIdentifier).font(.caption).foregroundColor(.secondary).lineLimit(1)
                    }
                }.padding(.vertical, 4)
                DetailRow(title: "版本 / Build", value: "\(app.version ?? "未知") / \(app.buildVersion ?? "未知")")
                DetailRow(title: "类型", value: app.isSystemApplication ? "系统应用" : "用户应用")
            }
            Section {
                Button { onImport() } label: { Label("注入", systemImage: "square.and.arrow.down") }
            }
            Section {
                DisclosureGroup("高级信息") {
                    DetailRow(title: "Bundle 路径", value: app.bundlePath)
                    DetailRow(title: "可执行文件", value: app.executableName ?? "未声明")
                    DetailRow(title: "可执行路径", value: app.executablePath ?? "文件不存在或未能核验")
                }.font(.footnote)
            }
            Section("关联插件开关") {
                if currentPlugins.isEmpty {
                    Text("当前没有关联插件，可注入插件或添加扩展关联后，可在此进行开关管理。")
                        .font(.footnote).foregroundColor(.secondary)
                }
                ForEach(currentPlugins) { plugin in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(plugin.displayName).font(.subheadline)
                                Text(Self.pluginMetaLine(plugin, app: app, policy: store.appPolicySummary(plugin, app: app)))
                                    .font(.caption2).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer(minLength: 4)
                            Toggle("允许注入", isOn: Binding(
                                get: { store.appPreferenceEnabled(plugin, app: app) },
                                set: { value in Task { await store.setAppOverride(value, plugin: plugin, app: app) } }
                            ))
                            .labelsHidden()
                            .disabled(plugin.ownership == .unknown || store.isSavingConfiguration)
                        }
                        if store.hasAppOverride(plugin, app: app) {
                            Button("恢复跟随总开关") {
                                Task { await store.setAppOverride(nil, plugin: plugin, app: app) }
                            }.font(.caption)
                        }
                    }.padding(.vertical, 2)
                }
                if currentPlugins.contains(where: { $0.ownership != .unknown }) {
                    Text("重启目标 App 后生效。").font(.footnote).foregroundColor(.secondary)
                }
            }
        }
        .navigationTitle("应用详情").navigationBarTitleDisplayMode(.inline)
    }
}

private struct PackagePluginGroup: Identifiable {
    let id: String
    let title: String
    let ownership: InventoryOwnership
    let plugins: [InventoryPlugin]
}

private struct PluginsInventoryPage: View {
    private enum Filter { case all, managed }
    @ObservedObject var store: InventoryPresentationStore
    let onManagedUpdate: (ManagedPackageRecord, InstallJobOperation) -> Void
    var onRequestLocalDPKG: (InstallJobOperation) -> Void = { _ in }
    @State private var filter: Filter = .all
    @State private var query = ""
    private var groups: [PackagePluginGroup] {
        let scoped = filter == .managed ? store.plugins.filter { $0.ownership == .injectManager } : store.plugins
        let grouped = Dictionary(grouping: scoped, by: \.packageGroupIdentifier)
        return grouped.map { key, values in
            let ordered = values.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
            let first = ordered[0]
            let packageTitle: String
            if let managedID = first.managedPackageIdentifier,
               let managed = store.managedPackages.first(where: { $0.managedPackageIdentifier == managedID }) {
                packageTitle = managed.displayName
            } else if let packageID = first.packageIdentifier,
                      let dpkg = store.dpkgPackages.first(where: {
                          $0.packageIdentifier.caseInsensitiveCompare(packageID) == .orderedSame &&
                          $0.packageDatabaseRoot.caseInsensitiveCompare(first.packageDatabaseRoot ?? "") == .orderedSame &&
                          ($0.architecture == "all" || first.architecture == nil || $0.architecture.caseInsensitiveCompare(first.architecture ?? "") == .orderedSame)
                      }) {
                packageTitle = dpkg.displayName
            } else {
                packageTitle = first.displayName
            }
            return PackagePluginGroup(id: key,
                title: packageTitle,
                ownership: first.ownership,
                plugins: ordered)
        }.filter { group in
            query.isEmpty || group.title.localizedCaseInsensitiveContains(query) || group.id.localizedCaseInsensitiveContains(query) || group.plugins.contains { $0.identifier.localizedCaseInsensitiveContains(query) }
        }.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }
    private func associatedApps(for group: PackagePluginGroup) -> [InventoryApplication] {
        var seenBundleIDs = Set<String>()
        let associatedApplications = group.plugins
            .flatMap { plugin in store.applications(for: plugin) }
            .filter { application in
                seenBundleIDs.insert(application.bundleIdentifier.lowercased()).inserted
            }
        return associatedApplications.sorted {
            $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending
        }
    }
    private func componentSummary(ownership: InventoryOwnership, pluginCount: Int, componentCount: Int) -> String {
        switch ownership {
        case .packageManager:
            return pluginCount > 1 ? "DPKG 软件包 · \(pluginCount) 个插件 · \(componentCount) 个组件" : "DPKG 软件包 · \(componentCount) 个组件"
        case .injectManager:
            return pluginCount > 1 ? "Managed 软件包 · \(pluginCount) 个插件 · \(componentCount) 个组件" : "Managed 软件包 · \(componentCount) 个组件"
        case .unknown:
            return "本地组件 · \(componentCount) 个文件"
        }
    }
    private func targetAppSummary(_ apps: [InventoryApplication]) -> String {
        guard let first = apps.first else { return "" }
        if apps.count == 1 { return first.displayName }
        return "\(first.displayName) 等 \(apps.count) 个 APP"
    }
    var body: some View {
        List {
            InventorySearchField(text: $query, prompt: "搜索插件名称或标识")
            Section {
                HStack { Label("插件库存", systemImage: "puzzlepiece.extension"); Spacer(); Text("\(store.plugins.count)").font(.title3.monospacedDigit()) }
                Text(store.isScanningInventory ? "正在扫描…" : "共 \(store.plugins.count) 个插件").font(.footnote).foregroundColor(.secondary)
                if !store.inventoryScanComplete || !store.scanWarnings.isEmpty {
                    DisclosureGroup("部分目录未能读取（\(store.scanWarnings.count)）") {
                        ForEach(Array(store.scanWarnings.enumerated()), id: \.offset) { _, warning in
                            Text(warning).font(.caption2).foregroundColor(.secondary).textSelection(.enabled)
                        }
                    }.font(.footnote)
                }
            }
            if groups.isEmpty { Text(filter == .managed ? "暂无 Managed 插件。" : "没有匹配的插件。").foregroundColor(.secondary) }
            else {
                Section(filter == .managed ? "Managed 插件" : "已发现插件") {
                    ForEach(groups) { group in
                        HStack(spacing: 12) {
                            NavigationLink {
                                if group.plugins.count == 1, let onlyPlugin = group.plugins.first {
                                    PluginInventoryDetail(plugin: onlyPlugin,
                                                          managedPackage: store.managedPackage(for: onlyPlugin),
                                                          store: store,
                                                          onManagedUpdate: onManagedUpdate,
                                                          onRequestLocalDPKG: onRequestLocalDPKG)
                                } else {
                                    PackagePluginGroupDetail(group: group, store: store,
                                                             onManagedUpdate: onManagedUpdate,
                                                             onRequestLocalDPKG: onRequestLocalDPKG)
                                }
                            } label: {
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(alignment: .firstTextBaseline) {
                                        Text(group.title).font(.body.weight(.semibold)).lineLimit(1)
                                        Spacer(minLength: 8)
                                        if group.ownership != .unknown {
                                            let enabled = store.packageGlobalEnabled(group.plugins)
                                            Text(enabled ? "已开启" : "已停用")
                                                .font(.subheadline.weight(.medium))
                                                .foregroundColor(enabled ? .green : .secondary)
                                        }
                                    }
                                    if group.ownership == .unknown {
                                        Text("本地扫描组件").font(.caption).foregroundColor(.secondary).lineLimit(1)
                                    } else {
                                        Text(group.plugins.first?.managedPackageIdentifier ?? group.plugins.first?.packageIdentifier ?? group.id)
                                            .font(.caption).foregroundColor(.secondary).lineLimit(1)
                                    }
                                    let componentCount = group.plugins.reduce(0) { $0 + $1.components.count }
                                    Text(componentSummary(ownership: group.ownership, pluginCount: group.plugins.count, componentCount: componentCount))
                                        .font(.caption2).foregroundColor(.secondary)
                                    let apps = associatedApps(for: group)
                                    if apps.isEmpty {
                                        Text("尚无已发现的目标 APP").font(.caption2).foregroundColor(.secondary)
                                    } else {
                                        HStack(spacing: 6) {
                                            HStack(spacing: -6) {
                                                ForEach(Array(apps.prefix(3))) { app in
                                                    ApplicationIconView(app: app, size: 18)
                                                        .overlay(Circle().stroke(Color(.systemBackground), lineWidth: 1.5))
                                                }
                                            }
                                            Text(targetAppSummary(apps))
                                                .font(.caption2).foregroundColor(.secondary).lineLimit(1)
                                        }
                                    }
                                }.padding(.vertical, 3)
                            }
                        }
                    }
                }
            }
        }.listStyle(.insetGrouped).navigationTitle("插件")
            .toolbar {
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button { filter = filter == .all ? .managed : .all } label: {
                        Image(systemName: filter == .managed
                              ? "line.3.horizontal.decrease.circle.fill"
                              : "line.3.horizontal.decrease.circle")
                    }
                    .accessibilityLabel(filter == .all ? "只显示 Managed 插件" : "显示全部插件")
                    Button { Task { await store.scanInventory() } } label: { Image(systemName: "arrow.clockwise") }.disabled(store.isScanningInventory)
                }
            }
            .refreshable { await store.scanInventory() }
    }
}

private struct PackagePluginGroupDetail: View {
    let group: PackagePluginGroup
    @ObservedObject var store: InventoryPresentationStore
    let onManagedUpdate: (ManagedPackageRecord, InstallJobOperation) -> Void
    var onRequestLocalDPKG: (InstallJobOperation) -> Void = { _ in }
    private var currentPlugins: [InventoryPlugin] {
        store.plugins.filter { $0.packageGroupIdentifier == group.id }
            .sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }
    }
    var body: some View {
        List {
            Section("软件包信息") {
                DetailRow(title: "软件包名称", value: group.title)
                DetailRow(title: "管理归属", value: ownershipTitle(group.ownership))
                DetailRow(title: "包含插件", value: "\(currentPlugins.count)")
                DetailRow(title: "组件总数", value: "\(currentPlugins.reduce(0) { $0 + $1.components.count })")
            }
            Section("插件") {
                ForEach(currentPlugins) { plugin in
                    NavigationLink {
                        PluginInventoryDetail(plugin: plugin, managedPackage: store.managedPackage(for: plugin), store: store, onManagedUpdate: onManagedUpdate, onRequestLocalDPKG: onRequestLocalDPKG)
                    } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(plugin.displayName)
                            Text(plugin.ownership == .unknown ? "本地扫描组件" : (plugin.packageIdentifier ?? plugin.identifier))
                                .font(.caption).foregroundColor(.secondary).lineLimit(1)
                            Text("\(plugin.components.count) 个组件 · 关联 App \(store.applications(for: plugin).count)").font(.caption2).foregroundColor(.secondary)
                        }
                    }
                }
            }
        }.navigationTitle("软件包详情").navigationBarTitleDisplayMode(.inline)
    }
}

private struct PluginInventoryDetail: View {
    let plugin: InventoryPlugin
    let managedPackage: ManagedPackageRecord?
    @ObservedObject var store: InventoryPresentationStore
    let onManagedUpdate: (ManagedPackageRecord, InstallJobOperation) -> Void
    var onRequestLocalDPKG: (InstallJobOperation) -> Void = { _ in }
    @State private var componentsExpanded = false
    @State private var showingPackageActions = false
    @State private var showingPackageActionConfirmation = false
    private var currentPlugin: InventoryPlugin { store.plugins.first(where: { $0.identifier == plugin.identifier }) ?? plugin }
    private var currentApps: [InventoryApplication] { store.applications(for: currentPlugin) }
    private var matchedDPKGPackage: InventoryDPKGPackage? {
        guard let packageID = currentPlugin.packageIdentifier else { return nil }
        return store.dpkgPackages.first { record in
            record.packageIdentifier.caseInsensitiveCompare(packageID) == .orderedSame &&
            (currentPlugin.packageDatabaseRoot == nil ||
             record.packageDatabaseRoot.caseInsensitiveCompare(currentPlugin.packageDatabaseRoot ?? "") == .orderedSame) &&
            (record.architecture == "all" || currentPlugin.architecture == nil ||
             record.architecture.caseInsensitiveCompare(currentPlugin.architecture ?? "") == .orderedSame)
        }
    }
    private var canUninstallPackage: Bool {
        if currentPlugin.ownership == .injectManager {
            return managedPackage?.state == .installed
        }
        if currentPlugin.ownership == .packageManager, let dpkgPackage = matchedDPKGPackage {
            return dpkgPackage.currentState == .installed && !dpkgPackage.essential
        }
        return false
    }
    private var canRequestLocalDPKGAction: Bool {
        currentPlugin.ownership == .packageManager && matchedDPKGPackage?.currentState == .installed
    }
    var body: some View {
        List {
            Section("插件信息") {
                DetailRow(title: "名称", value: currentPlugin.displayName)
                DetailRow(title: "标识", value: currentPlugin.managedPackageIdentifier ?? currentPlugin.packageIdentifier ?? "归属待确认")
                DisclosureGroup("高级信息") {
                    DetailRow(title: "管理归属", value: ownershipTitle(currentPlugin.ownership))
                    if currentPlugin.ownership == .packageManager, let status = currentPlugin.packageStatus, !status.isEmpty {
                        DetailRow(title: "DPKG 状态", value: status)
                    }
                    if let maintainer = currentPlugin.maintainer ?? managedPackage?.maintainer, !maintainer.isEmpty {
                        DetailRow(title: "维护者", value: maintainer)
                    }
                    DetailRow(title: "版本 · 架构 · 作者", value: "\(currentPlugin.version ?? managedPackage?.version ?? "未知") · \(currentPlugin.architecture ?? managedPackage?.architecture ?? "未知") · \(currentPlugin.author ?? managedPackage?.author ?? "未知")")
                    if let source = managedPackage?.originalFileName, !source.isEmpty {
                        DetailRow(title: "来源文件", value: source)
                    }
                    if let receipt = managedPackage?.receiptIdentifier { DetailRow(title: "Receipt", value: receipt) }
                    if let root = currentPlugin.packageDatabaseRoot { DetailRow(title: "软件包数据库", value: root) }
                }.font(.footnote)
            }
            Section {
                DisclosureGroup(isExpanded: $componentsExpanded) {
                    ForEach(currentPlugin.components) { component in
                        VStack(alignment: .leading, spacing: 3) { HStack { Text(component.name); Spacer(); Text(component.kind).font(.caption).foregroundColor(.secondary) }; Text(component.path).font(.caption2).foregroundColor(.secondary).textSelection(.enabled) }.padding(.vertical, 2)
                    }
                } label: { Text("组件信息 · \(currentPlugin.components.count)") }
            }
            Section("总开关") {
                let packagePlugins = store.packagePlugins(for: currentPlugin)
                Toggle("启用此插件包", isOn: Binding(
                    get: { store.packageGlobalEnabled(packagePlugins) },
                    set: { value in Task { await store.setPackageGlobal(value, plugins: packagePlugins) } }
                ))
                .disabled(currentPlugin.ownership == .unknown || store.isSavingConfiguration || packagePlugins.isEmpty)
            }
            Section("关联 App 开关") {
                NavigationLink {
                    PluginAssociationManagementView(plugin: currentPlugin, applications: store.applications, store: store)
                } label: {
                    Text("管理扩展关联")
                }
                if currentApps.isEmpty {
                    Text("当前没有关联 App。")
                        .font(.footnote).foregroundColor(.secondary)
                }
                ForEach(currentApps) { app in
                    VStack(alignment: .leading, spacing: 5) {
                        HStack(spacing: 10) {
                            ApplicationIconView(app: app, size: 32)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(app.displayName).font(.subheadline)
                                Text("\(app.bundleIdentifier) · \(store.appPolicySummary(currentPlugin, app: app))")
                                    .font(.caption2).foregroundColor(.secondary).lineLimit(1)
                            }
                            Spacer(minLength: 4)
                            Toggle("允许注入", isOn: Binding(
                                get: { store.appPreferenceEnabled(currentPlugin, app: app) },
                                set: { value in Task { await store.setAppOverride(value, plugin: currentPlugin, app: app) } }
                            )).labelsHidden().disabled(currentPlugin.ownership == .unknown || store.isSavingConfiguration)
                        }
                        if store.hasAppOverride(currentPlugin, app: app) {
                            Button("恢复跟随总开关") {
                                Task { await store.setAppOverride(nil, plugin: currentPlugin, app: app) }
                            }.font(.caption)
                        }
                    }.padding(.vertical, 2)
                }
                Text(currentPlugin.ownership == .unknown ? "本地组件仅保存扩展关联。" : "重启目标 App 后生效。")
                    .font(.footnote).foregroundColor(.secondary)
            }
            if canUninstallPackage || canRequestLocalDPKGAction ||
                (currentPlugin.ownership == .injectManager && managedPackage?.state == .installed) {
                Section("包操作") {
                    Button {
                        showingPackageActions = true
                    } label: {
                        Label("更新 / 重装 / 卸载", systemImage: "ellipsis.circle")
                    }
                }
            }
        }
        .navigationTitle("插件详情").navigationBarTitleDisplayMode(.inline)
            .confirmationDialog("选择包操作", isPresented: $showingPackageActions, titleVisibility: .visible) {
                if currentPlugin.ownership == .injectManager, let managedPackage, managedPackage.state == .installed {
                    Button("更新软件包") { onManagedUpdate(managedPackage, .update) }
                    Button("重新安装软件包") { onManagedUpdate(managedPackage, .reinstall) }
                }
                if canRequestLocalDPKGAction {
                    Button("选择 DEB 更新") { onRequestLocalDPKG(.update) }
                    Button("选择 DEB 重装") { onRequestLocalDPKG(.reinstall) }
                }
                if canUninstallPackage {
                    Button("卸载软件包", role: .destructive) { showingPackageActionConfirmation = true }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text(currentPlugin.displayName)
            }
            .confirmationDialog("确认卸载 \(currentPlugin.displayName)？", isPresented: $showingPackageActionConfirmation, titleVisibility: .visible) {
                Button("确认卸载", role: .destructive) { Task { await store.uninstall(currentPlugin) } }
                Button("取消", role: .cancel) {}
            } message: { Text(currentPlugin.ownership == .injectManager ? "将移除 InjectManager 管理的插件文件；系统确认操作完成后才更新列表状态。" : "将通过系统包管理器卸载；InjectManager 不会直接删除包文件。") }
    }
}

/// Secondary management page: native relations are immutable; the user submits the complete extension set.
private struct PluginAssociationManagementView: View {
    let plugin: InventoryPlugin
    let applications: [InventoryApplication]
    @ObservedObject var store: InventoryPresentationStore
    @Environment(\.dismiss) private var dismiss
    @State private var selected: Set<String> = []
    @State private var isSaving = false
    @State private var errorMessage: String?
    private var nativeIDs: Set<String> { Set(plugin.associatedBundleIdentifiers.map { $0.lowercased() }) }
    private var candidates: [InventoryApplication] { applications.filter { !nativeIDs.contains($0.bundleIdentifier.lowercased()) }.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending } }
    var body: some View {
        List {
            Section("原生关联 · 不可修改") {
                if plugin.associatedBundleIdentifiers.isEmpty { Text("没有原生关联。").foregroundColor(.secondary) }
                ForEach(plugin.associatedBundleIdentifiers, id: \.self) { id in
                    HStack(spacing: 10) {
                        Image(systemName: "lock.fill").foregroundColor(.secondary)
                        if let app = applications.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(id) == .orderedSame }) {
                            ApplicationIconView(app: app, size: 30)
                        }
                        VStack(alignment: .leading, spacing: 3) { Text(applications.first(where: { $0.bundleIdentifier.caseInsensitiveCompare(id) == .orderedSame })?.displayName ?? "未扫描到的 APP"); Text(id).font(.caption).foregroundColor(.secondary) }
                    }
                }
            }
            Section("扩展关联 · 可管理") {
                if plugin.ownership == .unknown {
                    Text("当前为散装组件：提交只保存本地关联记录，不会修改注入配置。")
                        .font(.footnote).foregroundColor(.orange)
                }
                ForEach(candidates) { app in
                    Button { let key = app.bundleIdentifier.lowercased(); if selected.contains(key) { selected.remove(key) } else { selected.insert(key) } } label: {
                        HStack(spacing: 10) {
                            Image(systemName: selected.contains(app.bundleIdentifier.lowercased()) ? "checkmark.square.fill" : "square").foregroundColor(.accentColor)
                            ApplicationIconView(app: app, size: 30)
                            VStack(alignment: .leading, spacing: 3) { Text(app.displayName).foregroundColor(.primary); Text(app.bundleIdentifier).font(.caption).foregroundColor(.secondary) }
                            Spacer()
                        }
                    }.buttonStyle(.plain)
                }
                ForEach(plugin.extendedAssociatedBundleIdentifiers.filter { id in !applications.contains(where: { $0.bundleIdentifier.caseInsensitiveCompare(id) == .orderedSame }) }, id: \.self) { id in
                    Button { let key = id.lowercased(); if selected.contains(key) { selected.remove(key) } else { selected.insert(key) } } label: {
                        HStack(spacing: 10) {
                            Image(systemName: selected.contains(id.lowercased()) ? "checkmark.square.fill" : "square").foregroundColor(.accentColor)
                            RoundedRectangle(cornerRadius: 7).fill(Color.secondary.opacity(0.14)).frame(width: 30, height: 30)
                                .overlay(Image(systemName: "app").font(.caption).foregroundColor(.secondary))
                            VStack(alignment: .leading, spacing: 3) { Text("暂未扫描到的 App").foregroundColor(.primary); Text(id).font(.caption).foregroundColor(.secondary) }
                            Spacer()
                        }
                    }.buttonStyle(.plain)
                }
            }
            Section {
                Text("已选择 \(selected.count) 个扩展关联 APP").font(.subheadline)
                if let errorMessage { Text(errorMessage).font(.footnote).foregroundColor(.red) }
                HStack { Button("取消") { dismiss() }.frame(maxWidth: .infinity); Button(isSaving ? "提交中…" : "提交") {
                    isSaving = true
                    Task { do { try await store.replaceExtended(selected, plugin: plugin); dismiss() } catch { errorMessage = error.localizedDescription }; isSaving = false }
                }.frame(maxWidth: .infinity).disabled(isSaving) }
                Text(plugin.ownership == .unknown
                     ? "提交后仅保存本地关联记录，不会修改注入配置。"
                     : "原生关联保持不变；保存后，当前配置支持的目标会在 App 下次启动时生效。")
                    .font(.footnote).foregroundColor(.secondary)
            }
        }
        .navigationTitle("管理扩展关联").navigationBarTitleDisplayMode(.inline)
        .onAppear { selected = Set(plugin.extendedAssociatedBundleIdentifiers.map { $0.lowercased() }) }
    }
}

private struct SourcesInventoryPage: View {
    @ObservedObject var store: InventoryPresentationStore
    let catalog: (any RepositoryCatalogRepository)?
    let refreshService: RepositoryIndexRefreshService?
    let e9CatalogPublisher: E9RepositoryCatalogPublisher?
    let e9ManagedIdentityReader: E9ManagedPackageIdentityReader?
    let onCatalogMutation: () async -> Void
    let downloader: RepositoryPackageDownloadService?
    let downloadDirectory: URL?
    let managedUpdateWorkflow: ManagedRepositoryUpdateWorkflow?
    let onInstall: (URL, RepositoryPackageRecord, InstallJobOperation) -> Void
    let onUninstall: (InventoryDPKGPackage) -> Void
    @State private var repositories: [RepositoryRecord] = []
    @State private var packages: [RepositoryPackageRecord] = []
    @State private var query = ""
    @AppStorage("E9.RepositorySearchHistory.v1") private var searchHistoryJSON = "[]"
    @State private var showingEditor = false
    @State private var editingRepository: RepositoryRecord?
    @State private var showingDeleteConfirmation = false
    @State private var repositoryPendingDelete: RepositoryRecord?
    @State private var status: String?
    @State private var isRefreshingAll = false

    private let browsing = RepositoryBrowsingService()
    private var searchResults: [RepositoryPackageRecord] {
        browsing.search(query: query, repositories: repositories, packages: packages, scope: .all)
    }
    private var enabledRepositoryCount: Int { repositories.filter(\.isEnabled).count }
    private var failedRepositoryCount: Int { repositories.filter { $0.refreshState == "failed" }.count }
    private var latestSuccessfulRefresh: Date? {
        repositories.filter { $0.refreshState == "verified" }.compactMap(\.lastRefresh).max()
    }
    private var searchHistory: [String] {
        (try? JSONDecoder().decode([String].self, from: Data(searchHistoryJSON.utf8))) ?? []
    }
    private func rememberSearch() {
        let term = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !term.isEmpty else { return }
        var values = searchHistory.filter { $0.localizedCaseInsensitiveCompare(term) != .orderedSame }
        values.insert(term, at: 0)
        searchHistoryJSON = String(data: (try? JSONEncoder().encode(Array(values.prefix(10)))) ?? Data("[]".utf8), encoding: .utf8) ?? "[]"
    }

    var body: some View {
        List {
            InventorySearchField(text: $query, prompt: "搜索软件包名称、标识或软件源")
                .onSubmit(rememberSearch)
            if query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Section {
                    HStack { Label("软件源库存", systemImage: "shippingbox"); Spacer(); Text("\(repositories.count)").font(.title3.monospacedDigit()) }
                    Text("启用 \(enabledRepositoryCount) 个 · 软件包 \(packages.count) 个").font(.footnote).foregroundColor(.secondary)
                    HStack {
                        Text("更新失败")
                        Spacer()
                        Text("\(failedRepositoryCount)").foregroundColor(failedRepositoryCount > 0 ? .red : .secondary)
                    }.font(.footnote)
                    if let latestSuccessfulRefresh {
                        Text("最近成功更新：\(latestSuccessfulRefresh.formatted(date: .abbreviated, time: .shortened))")
                            .font(.caption2).foregroundColor(.secondary)
                    }
                    if isRefreshingAll {
                        HStack(spacing: 8) { ProgressView(); Text("正在更新全部软件源…").font(.footnote).foregroundColor(.secondary) }
                    }
                }
                if !searchHistory.isEmpty {
                    Section("最近搜索") {
                        ForEach(searchHistory, id: \.self) { term in
                            Button { query = term } label: { Label(term, systemImage: "clock.arrow.circlepath").foregroundColor(.primary) }
                        }
                        Button("清除搜索历史", role: .destructive) { searchHistoryJSON = "[]" }
                    }
                }
            }
            if !query.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                Section("搜索结果 · \(searchResults.count)") {
                    if searchResults.isEmpty { Text("没有匹配的软件包。") }
                    ForEach(searchResults) { package in
                        NavigationLink { packageDetailPage(for: package) } label: {
                            RepositoryPackageRow(package: package)
                        }
                    }
                }
            }
            if repositories.isEmpty {
                Text("尚未添加软件源。添加 APT 软件源后，可浏览其分类与 DEB 软件包。")
                    .font(.footnote).foregroundColor(.secondary)
            } else {
                Section("软件源列表") {
                    ForEach(repositories) { repository in
                        RepositoryListRow(
                            repository: repository,
                            packageCount: packages.filter { $0.repositoryID == repository.id }.count,
                            refreshAvailable: refreshService != nil,
                            destination: { repositoryCategoriesPage(for: repository) },
                            onToggleEnabled: { Task { await setEnabled(repository, !repository.isEnabled) } },
                            onEdit: { editingRepository = repository; showingEditor = true },
                            onRefresh: { Task { await refresh(repository) } },
                            onDelete: { repositoryPendingDelete = repository; showingDeleteConfirmation = true }
                        )
                    }
                }
            }
            if let status { Section("状态") { Text(status).font(.footnote) } }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("软件源")
        .toolbar {
            ToolbarItemGroup(placement: .navigationBarTrailing) {
                Button { Task { await refreshAll() } } label: { Image(systemName: "arrow.clockwise") }
                    .disabled(isRefreshingAll || refreshService == nil)
                    .accessibilityLabel("刷新全部软件源")
                Button { editingRepository = nil; showingEditor = true } label: { Image(systemName: "plus") }
                    .accessibilityLabel("添加软件源")
            }
        }
        .refreshable { await refreshAll() }
        .onAppear { Task { await load() } }
        .sheet(isPresented: $showingEditor) {
            RepositoryEditorSheet(repository: editingRepository) { saved in Task { await save(saved) } }
        }
        .alert("删除软件源？", isPresented: $showingDeleteConfirmation) {
            Button("删除", role: .destructive) { if let item = repositoryPendingDelete { Task { await remove(item) } } }
            Button("取消", role: .cancel) { repositoryPendingDelete = nil }
        } message: { Text("删除只会移除该软件源及其远端索引，不会删除本机已安装软件或插件库存。") }
    }

    @ViewBuilder
    private func packageDetailPage(for package: RepositoryPackageRecord) -> some View {
        RepositoryPackageDetailPage(package: package,
            dpkgPackages: store.dpkgPackages,
            managedPackages: store.managedPackages,
            e9CatalogPublisher: e9CatalogPublisher,
            e9ManagedIdentityReader: e9ManagedIdentityReader,
            downloader: downloader,
            downloadDirectory: downloadDirectory,
            managedUpdateWorkflow: managedUpdateWorkflow,
            onInstall: onInstall,
            onUninstall: onUninstall,
            onManagedMutation: { await load() })
    }

    @ViewBuilder
    private func repositoryCategoriesPage(for repository: RepositoryRecord) -> some View {
        RepositoryCategoriesPage(repository: repository,
            packages: packages,
            catalog: catalog,
            refreshService: refreshService,
            onCatalogMutation: onCatalogMutation,
            downloader: downloader,
            downloadDirectory: downloadDirectory,
            detailBuilder: { package in AnyView(packageDetailPage(for: package)) },
            onRefresh: { await refresh(repository) })
    }

    private func load() async {
        guard let catalog else { status = "软件源数据库未就绪。"; return }
        do {
            repositories = try await catalog.repositories()
            var all: [RepositoryPackageRecord] = []
            for repository in repositories { all += try await catalog.packages(repositoryID: repository.id) }
            packages = all
            status = nil
        } catch { status = error.localizedDescription }
    }
    private func save(_ repository: RepositoryRecord) async {
        guard let catalog else { return }
        do {
            if let previous = try await catalog.repositories().first(where: { $0.id == repository.id }),
               previous.baseURL != repository.baseURL || previous.distribution != repository.distribution ||
               previous.components != repository.components || previous.trustedKeyringPath != repository.trustedKeyringPath || previous.trustedKeyFingerprint != repository.trustedKeyFingerprint {
                var reset = repository; reset.lastRefresh = nil; reset.refreshState = "never"; reset.lastError = nil
                reset.keyringSHA256 = nil; reset.verifiedReleaseSHA256 = nil; reset.verifiedIndexPath = nil; reset.verifiedReleaseFields = nil; reset.verifiedSignerFingerprint = nil
                try await catalog.invalidateTrust(repository: reset)
                try await catalog.upsert(reset)
            } else { try await catalog.upsert(repository) }
            await onCatalogMutation()
            await load()
        } catch { status = error.localizedDescription }
    }
    private func setEnabled(_ repository: RepositoryRecord, _ enabled: Bool) async {
        guard let catalog else { return }; var updated = repository; updated.isEnabled = enabled
        do { try await catalog.upsert(updated); await onCatalogMutation(); await load() } catch { status = error.localizedDescription }
    }
    private func remove(_ repository: RepositoryRecord) async {
        guard let catalog else { return }
        do { try await catalog.remove(identifier: repository.id); await onCatalogMutation(); repositoryPendingDelete = nil; await load() }
        catch { status = error.localizedDescription }
    }
    private func refresh(_ repository: RepositoryRecord) async {
        guard let catalog, let refreshService else { status = "签名验证服务未配置。"; return }
        var generation: Int64?
        do {
            guard let currentRepository = try await catalog.repositories().first(where: { $0.id == repository.id }) else {
                status = "软件源已不存在。"; return
            }
            let token = try await catalog.beginRefresh(repositoryID: currentRepository.id)
            generation = token
            let result = try await refreshService.refresh(currentRepository)
            var updated = currentRepository; updated.lastRefresh = result.refreshedAt; updated.refreshState = "verified"; updated.lastError = nil
            updated.keyringSHA256 = result.keyringSHA256; updated.verifiedReleaseSHA256 = result.releaseSHA256
            updated.verifiedIndexPath = result.indexPath; updated.verifiedReleaseFields = result.release.fields; updated.verifiedSignerFingerprint = result.signerFingerprint
            try await catalog.commitVerifiedRefresh(repository: updated, records: result.packages, expectedGeneration: token)
            await onCatalogMutation()
            await load()
            status = "已验证并保存 \(result.packages.count) 个远端 DEB 软件包；尚未安装。"
        } catch {
            let currentRepository = (try? await catalog.repositories().first(where: { $0.id == repository.id })) ?? repository
            if let path = currentRepository.trustedKeyringPath,
               let currentDigest = try? SHA256Digest.fileHex(at: URL(fileURLWithPath: path)).digest,
               let storedDigest = currentRepository.keyringSHA256, currentDigest != storedDigest {
                var reset = currentRepository; reset.keyringSHA256 = currentDigest; reset.lastRefresh = nil
                reset.refreshState = "never"; reset.lastError = nil; reset.verifiedReleaseSHA256 = nil; reset.verifiedIndexPath = nil
                do {
                    try await catalog.invalidateTrust(repository: reset)
                    try await catalog.upsert(reset)
                    await onCatalogMutation()
                    status = "检测到信任密钥内容变化，已清除旧索引并要求重新验证。"
                } catch {
                    status = "检测到信任密钥变化，但旧索引清理未能提交：\(error.localizedDescription)"
                }
            } else if let generation {
                try? await catalog.markRefreshFailed(repositoryID: repository.id, expectedGeneration: generation, message: error.localizedDescription)
                status = error.localizedDescription
            } else { status = error.localizedDescription }
            await load()
        }
    }
    private func refreshAll() async {
        isRefreshingAll = true; defer { isRefreshingAll = false }
        for repository in repositories where repository.isEnabled { await refresh(repository) }
    }
}

private struct RepositoryListRow<Destination: View>: View {
    let repository: RepositoryRecord
    let packageCount: Int
    let refreshAvailable: Bool
    @ViewBuilder let destination: () -> Destination
    let onToggleEnabled: () -> Void
    let onEdit: () -> Void
    let onRefresh: () -> Void
    let onDelete: () -> Void

    private var suiteText: String {
        repository.distribution.isEmpty ? "Flat APT" : "Suite: \(repository.distribution) · \(repository.components.joined(separator: ", "))"
    }

    var body: some View {
        NavigationLink {
            destination()
        } label: {
            VStack(alignment: .leading, spacing: 5) {
                HStack {
                    Text(repository.name).font(.headline)
                    Spacer()
                    Circle().fill(repository.isEnabled ? Color.green : Color.secondary).frame(width: 7, height: 7)
                }
                Text(repository.baseURL).font(.caption).foregroundColor(.secondary).lineLimit(2)
                Text(suiteText).font(.caption2).foregroundColor(.secondary)
                Text(verbatim: "\(repository.refreshState) · \(packageCount) 个远端 Package")
                    .font(.caption2)
                    .foregroundColor(repository.refreshState == "failed" ? .red : .secondary)
            }
            .padding(.vertical, 3)
        }
        .contextMenu {
            Button(repository.isEnabled ? "停用" : "启用", action: onToggleEnabled)
            Button("编辑", action: onEdit)
            Button("刷新索引", action: onRefresh).disabled(!repository.isEnabled || !refreshAvailable)
            Button("删除", role: .destructive, action: onDelete)
        }
        .swipeActions {
            Button(role: .destructive, action: onDelete) { Label("删除", systemImage: "trash") }
            Button(action: onToggleEnabled) {
                Label(repository.isEnabled ? "停用" : "启用", systemImage: "power")
            }.tint(.orange)
        }
    }
}

private struct RepositoryCategoriesPage: View {
    let repository: RepositoryRecord
    let packages: [RepositoryPackageRecord]
    let catalog: (any RepositoryCatalogRepository)?
    let refreshService: RepositoryIndexRefreshService?
    let onCatalogMutation: () async -> Void
    let downloader: RepositoryPackageDownloadService?
    let downloadDirectory: URL?
    let detailBuilder: (RepositoryPackageRecord) -> AnyView
    let onRefresh: () async -> Void
    @State private var catalogPackages: [RepositoryPackageRecord] = []
    @State private var didLoadCatalogPackages = false
    @State private var showingKeyImporter = false
    @State private var status: String?
    private let browsing = RepositoryBrowsingService()
    private var sourcePackages: [RepositoryPackageRecord] { didLoadCatalogPackages ? catalogPackages : packages.filter { $0.repositoryID == repository.id } }
    private var categories: [RepositoryCategory] { browsing.categories(repositoryID: repository.id, packages: sourcePackages) }

    var body: some View {
        List {
            Section("来源信息") {
                DetailRow(title: "软件源", value: repository.name)
                DetailRow(title: "地址", value: repository.baseURL)
                DetailRow(title: "Distribution", value: repository.distribution.isEmpty ? "Flat" : repository.distribution)
                DetailRow(title: "Components", value: repository.components.joined(separator: ", "))
                DetailRow(title: "索引状态", value: repository.refreshState == "failed" && repository.lastRefresh != nil ? "本次刷新失败 · 保留上次已验证索引" : repository.refreshState)
                DetailRow(title: "上次成功验证", value: repository.lastRefresh.map { DateFormatter.localizedString(from: $0, dateStyle: .medium, timeStyle: .short) } ?? "从未验证")
                if let fields = repository.verifiedReleaseFields {
                    if let value = fields["origin"] { DetailRow(title: "Release Origin", value: value) }
                    if let value = fields["label"] { DetailRow(title: "Release Label", value: value) }
                    if let value = fields["suite"] ?? fields["codename"] { DetailRow(title: "Suite / Codename", value: value) }
                    if let value = fields["date"] { DetailRow(title: "Release Date", value: value) }
                    if let value = fields["valid-until"] { DetailRow(title: "Valid-Until", value: value) }
                    if let value = fields["architectures"] { DetailRow(title: "Architectures", value: value) }
                    if let value = fields["components"] { DetailRow(title: "Components", value: value) }
                }
                if let fingerprint = repository.trustedKeyFingerprint { DetailRow(title: "固定签名者指纹", value: fingerprint) }
                if let fingerprint = repository.verifiedSignerFingerprint { DetailRow(title: "最近验证签名者", value: fingerprint) }
                Button { showingKeyImporter = true } label: { Label("导入信任密钥", systemImage: "key.fill") }
                Button { Task { await onRefresh(); await load() } } label: { Label("刷新并验证索引", systemImage: "arrow.clockwise") }
                    .disabled(!repository.isEnabled || refreshService == nil)
                if let status { Text(status).font(.footnote).foregroundColor(.secondary) }
            }
            Section("分类") {
                if categories.isEmpty { Text("暂无已验证的软件包分类。请导入该软件源的信任密钥并刷新索引。") }
                ForEach(categories) { category in
                    NavigationLink {
                        RepositoryPackageListPage(repository: repository, category: category.section, packages: sourcePackages,
                            detailBuilder: detailBuilder, downloader: downloader, downloadDirectory: downloadDirectory)
                    } label: {
                        HStack { Image(systemName: "folder").foregroundColor(.accentColor); Text(category.section); Spacer(); Text("\(category.packageCount)").foregroundColor(.secondary) }
                    }
                }
            }
        }
        .navigationTitle(repository.name).navigationBarTitleDisplayMode(.inline)
        .fileImporter(isPresented: $showingKeyImporter, allowedContentTypes: [.data], allowsMultipleSelection: false) { result in
            do {
                guard let url = try result.get().first else { return }
                let root = try InjectManagerApplicationDirectories.storageDirectoryURL(create: true)
                    .appendingPathComponent("RepositoryKeyrings", isDirectory: true)
                try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
                let staged = root.appendingPathComponent(".\(repository.id.uuidString).\(UUID().uuidString).staged")
                let access = url.startAccessingSecurityScopedResource(); defer { if access { url.stopAccessingSecurityScopedResource() } }
                try FileManager.default.copyItem(at: url, to: staged)
                let stagedAttributes = try FileManager.default.attributesOfItem(atPath: staged.path)
                guard (stagedAttributes[.size] as? NSNumber)?.intValue ?? 0 > 0 else {
                    try? FileManager.default.removeItem(at: staged)
                    throw RepositoryRefreshError.invalidKeyring
                }
                let stagedDigest = try SHA256Digest.fileHex(at: staged).digest
                let destination = root.appendingPathComponent("\(repository.id.uuidString)-\(stagedDigest).gpg")
                // Keyrings are immutable/content-addressed. Never replace the live trust file
                // before the database transaction invalidates the old verified snapshot.
                if FileManager.default.fileExists(atPath: destination.path) {
                    try FileManager.default.removeItem(at: staged)
                } else { try FileManager.default.moveItem(at: staged, to: destination) }
                let previousKeyringPath = repository.trustedKeyringPath
                Task {
                    guard let catalog else { try? FileManager.default.removeItem(at: destination); return }
                    var updated = repository; updated.trustedKeyringPath = destination.path; updated.trustedKeyFingerprint = nil
                    do {
                        updated.keyringSHA256 = stagedDigest
                        updated.lastRefresh = nil; updated.refreshState = "never"; updated.lastError = nil
                        updated.verifiedReleaseSHA256 = nil; updated.verifiedIndexPath = nil; updated.verifiedReleaseFields = nil; updated.verifiedSignerFingerprint = nil
                        try await catalog.invalidateTrust(repository: updated)
                        await onCatalogMutation()
                        if let previousKeyringPath, previousKeyringPath != destination.path {
                            let previousURL = URL(fileURLWithPath: previousKeyringPath).standardizedFileURL
                            if previousURL.deletingLastPathComponent() == root.standardizedFileURL,
                               previousURL.lastPathComponent.hasPrefix(repository.id.uuidString) {
                                try? FileManager.default.removeItem(at: previousURL)
                            }
                        }
                        status = "已导入独立信任密钥；旧索引已失效。请编辑软件源并填写该仓库公布的完整签名者指纹后再刷新。"
                    }
                    catch {
                        if previousKeyringPath != destination.path { try? FileManager.default.removeItem(at: destination) }
                        status = error.localizedDescription
                    }
                }
            } catch { status = error.localizedDescription }
        }
        .task { await load() }
    }
    private func load() async {
        guard let catalog else { return }
        do { catalogPackages = try await catalog.packages(repositoryID: repository.id); didLoadCatalogPackages = true }
        catch { status = error.localizedDescription }
    }
}

private struct RepositoryPackageListPage: View {
    let repository: RepositoryRecord
    let category: String
    let packages: [RepositoryPackageRecord]
    let detailBuilder: (RepositoryPackageRecord) -> AnyView
    let downloader: RepositoryPackageDownloadService?
    let downloadDirectory: URL?
    @State private var query = ""
    private var filtered: [RepositoryPackageRecord] {
        RepositoryBrowsingService().packages(repositoryID: repository.id, section: category, packages: packages, query: query)
    }
    var body: some View {
        List {
            InventorySearchField(text: $query, prompt: "搜索当前分类")
            if filtered.isEmpty { Text("当前分类没有匹配的软件包。") }
            ForEach(filtered) { package in
                NavigationLink { detailBuilder(package) } label: {
                    RepositoryPackageRow(package: package)
                }
            }
        }.listStyle(.insetGrouped).navigationTitle(category).navigationBarTitleDisplayMode(.inline)
    }
}

/// A remote-catalog row. It intentionally has no Local Inventory dependency;
/// local state is resolved only after the user opens the remote package detail.
private struct RepositoryPackageRow: View {
    let package: RepositoryPackageRecord
    var body: some View {
        HStack(spacing: 11) {
            if let icon = package.icon, let iconURL = URL(string: icon), iconURL.scheme == "https" {
                AsyncImage(url: iconURL) { image in image.resizable().scaledToFit() } placeholder: {
                    Image(systemName: "shippingbox").font(.title2).foregroundColor(.secondary)
                }.frame(width: 38, height: 38).clipShape(RoundedRectangle(cornerRadius: 8))
            } else {
                Image(systemName: "shippingbox").font(.title2).foregroundColor(.secondary).frame(width: 38, height: 38)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text(package.name ?? package.packageIdentifier).font(.headline)
                Text(package.packageIdentifier).font(.caption).foregroundColor(.secondary)
                Text("\(package.version) · \(package.architecture)").font(.caption2).foregroundColor(.secondary)
                Text(package.repositoryName).font(.caption2).foregroundColor(.accentColor)
                if let description = package.description?.components(separatedBy: "\n").first, !description.isEmpty {
                    Text(description).font(.caption).foregroundColor(.secondary).lineLimit(2)
                }
            }
        }.padding(.vertical, 3)
    }
}

private struct RepositoryPackageDetailPage: View {
    let package: RepositoryPackageRecord
    let dpkgPackages: [InventoryDPKGPackage]
    let managedPackages: [ManagedPackageRecord]
    let e9CatalogPublisher: E9RepositoryCatalogPublisher?
    let e9ManagedIdentityReader: E9ManagedPackageIdentityReader?
    private var localAssociation: RepositoryLocalPackageAssociation? { persistedAssociation }
    private var hasManagedAssociation: Bool { guard let localAssociation else { return true }; return !localAssociation.managedPackageIdentifiers.isEmpty || localAssociation.matchedPlugins.contains { $0.managedPackageIdentifier != nil } }
    private var matchedDPKGPackage: InventoryDPKGPackage? { dpkgPackages.first(where: { $0.packageIdentifier.caseInsensitiveCompare(package.packageIdentifier) == .orderedSame && $0.currentState == .installed && ($0.architecture == "all" || package.architecture == "all" || $0.architecture.caseInsensitiveCompare(package.architecture) == .orderedSame) }) }
    let downloader: RepositoryPackageDownloadService?
    let downloadDirectory: URL?
    let managedUpdateWorkflow: ManagedRepositoryUpdateWorkflow?
    let onInstall: (URL, RepositoryPackageRecord, InstallJobOperation) -> Void
    let onUninstall: (InventoryDPKGPackage) -> Void
    var onManagedMutation: () async -> Void = {}
    @State private var associationPublishStatus: String?
    @State private var persistedAssociation: RepositoryLocalPackageAssociation?
    @State private var isDownloading = false
    @State private var downloadedURL: URL?
    @State private var status: String?
    @State private var pendingAction: InstallJobOperation = .install
    @State private var showingActionConfirmation = false
    @State private var showingUninstallConfirmation = false
    @State private var showingManagedUpdateConfirmation = false
    @State private var isUpdatingManaged = false

    private var matchedManagedPackage: ManagedPackageRecord? {
        guard let localAssociation, localAssociation.managedPackageIdentifiers.count == 1,
              let id = localAssociation.managedPackageIdentifiers.first else { return nil }
        return managedPackages.first { $0.managedPackageIdentifier == id }
    }
    private var managedUpdateAvailable: Bool {
        if case .updateAvailable(owner: .managedPackage, _, _) = localAssociation?.status { return true }
        return false
    }

    var body: some View {
        List {
            Section("软件包") {
                if let icon = package.icon, let iconURL = URL(string: icon), iconURL.scheme == "https" {
                    AsyncImage(url: iconURL) { image in image.resizable().scaledToFit() } placeholder: { Image(systemName: "shippingbox.fill").font(.largeTitle).foregroundColor(.secondary) }
                        .frame(width: 64, height: 64).clipShape(RoundedRectangle(cornerRadius: 12))
                }
                DetailRow(title: "名称", value: package.name ?? package.packageIdentifier)
                DetailRow(title: "软件包 ID", value: package.packageIdentifier)
                DetailRow(title: "版本", value: package.version)
                DetailRow(title: "架构", value: package.architecture)
                DetailRow(title: "源分类", value: package.component.isEmpty ? "单一软件源" : package.component)
                DetailRow(title: "来源", value: package.repositoryName)
                DetailRow(title: "分类", value: package.section ?? "未分类")
                DetailRow(title: "下载地址", value: package.sourceURL.host ?? "未知")
                DetailRow(title: "作者", value: package.author ?? "未知")
                DetailRow(title: "维护者", value: package.maintainer ?? "未知")
                DetailRow(title: "下载大小", value: ByteCountFormatter.string(fromByteCount: package.size, countStyle: .file))
                if let installedSize = package.installedSize { DetailRow(title: "安装后大小", value: ByteCountFormatter.string(fromByteCount: installedSize * 1024, countStyle: .file)) }
                DisclosureGroup("校验与包路径") {
                    DetailRow(title: "SHA-256", value: package.sha256)
                    DetailRow(title: "文件路径", value: package.filename)
                    DetailRow(title: "依赖关系", value: package.depends ?? "无")
                    DetailRow(title: "主页", value: package.homepage ?? "无")
                }.font(.footnote)
            }
            Section("本机安装状态") {
                if let localAssociation {
                    DetailRow(title: "状态", value: localAssociation.status.title)
                    DetailRow(title: "详情", value: localAssociation.status.detail)
                    if !localAssociation.associatedBundleIdentifiers.isEmpty { DetailRow(title: "关联 APP", value: localAssociation.associatedBundleIdentifiers.joined(separator: ", ")) }
                    if !localAssociation.managedPackageIdentifiers.isEmpty { DetailRow(title: "Managed 插件包", value: localAssociation.managedPackageIdentifiers.joined(separator: ", ")) }
                    if !localAssociation.matchedPluginIdentifiers.isEmpty {
                        DisclosureGroup("本机记录标识") {
                            Text(localAssociation.matchedPluginIdentifiers.joined(separator: "\n"))
                                .font(.caption2).foregroundColor(.secondary).textSelection(.enabled)
                        }.font(.footnote)
                    }
                } else {
                    DetailRow(title: "状态", value: associationPublishStatus ?? "正在核对本机库存…")
                    DetailRow(title: "详情", value: "核对完成前不会推断为未安装，也不会绕过已有插件包关联执行安装。")
                }
            }
            if let localAssociation, !localAssociation.matchedPlugins.isEmpty {
                Section("已确认的本机插件") {
                        ForEach(localAssociation.matchedPlugins) { plugin in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(plugin.displayName).font(.subheadline.weight(.semibold))
                                if let version = plugin.version { Text("版本 \(version)").font(.caption2).foregroundColor(.secondary) }
                                let appIDs = plugin.associatedBundleIdentifiers + plugin.extendedAssociatedBundleIdentifiers
                                if !appIDs.isEmpty { Text("关联 APP：\(Array(Set(appIDs)).sorted().joined(separator: ", "))").font(.caption2) }
                                if !plugin.componentPaths.isEmpty {
                                    DisclosureGroup("组件路径（\(plugin.componentPaths.count)）") {
                                        Text(plugin.componentPaths.joined(separator: "\n"))
                                            .font(.caption2).foregroundColor(.secondary).textSelection(.enabled)
                                    }.font(.caption2)
                                }
                            }.padding(.vertical, 3)
                        }
                }
            }
            if let description = package.description {
                Section("完整描述") { Text(description.replacingOccurrences(of: "\n.", with: "\n")).font(.footnote).textSelection(.enabled) }
            }
            Section("获取与安装") {
                if managedUpdateAvailable, let matchedManagedPackage, managedUpdateWorkflow != nil {
                    Button { showingManagedUpdateConfirmation = true } label: {
                        Label(isUpdatingManaged ? "正在更新…" : "更新 Managed 插件包", systemImage: "arrow.triangle.2.circlepath")
                    }.disabled(isUpdatingManaged)
                    Text("仅在软件源、分类、包 ID 和架构完全匹配时开放；更新会保留原安装回执，不会交给系统包管理器。")
                        .font(.caption).foregroundColor(.secondary)
                }
                if let downloadedURL {
                    Text("已完成大小与 SHA-256 校验：\(downloadedURL.lastPathComponent)").font(.footnote).foregroundColor(.green)
                    Button { pendingAction = !dpkgPackages.contains(where: { $0.packageIdentifier.caseInsensitiveCompare(package.packageIdentifier) == .orderedSame && $0.currentState == .installed }) ? .install : .update; showingActionConfirmation = true } label: {
                        Label(!dpkgPackages.contains(where: { $0.packageIdentifier.caseInsensitiveCompare(package.packageIdentifier) == .orderedSame && $0.currentState == .installed }) ? "确认安装" : "确认更新", systemImage: "square.and.arrow.down")
                    }.disabled(hasManagedAssociation)
                    if dpkgPackages.contains(where: { $0.packageIdentifier.caseInsensitiveCompare(package.packageIdentifier) == .orderedSame && $0.currentState == .installed }) {
                        Button("重新安装") { pendingAction = .reinstall; showingActionConfirmation = true }
                            .disabled(hasManagedAssociation)
                    }
                    if localAssociation == nil {
                        Text("本机关联尚未完成验证；安装和重新安装入口暂时关闭。").font(.caption).foregroundColor(.secondary)
                    } else if hasManagedAssociation {
                        Text("本机已使用 Managed 方式管理此插件，不能直接覆盖安装；请使用专用更新流程。").font(.caption).foregroundColor(.secondary)
                    }
                    Text("确认后将检查安装包与设备环境，并按系统包安装或 Managed 安装流程执行。")
                        .font(.caption).foregroundColor(.secondary)
                    if let matchedDPKGPackage {
                        Button("卸载本机软件包", role: .destructive) { showingUninstallConfirmation = true }
                            .disabled(matchedDPKGPackage.essential)
                    }
                } else {
                    Button { Task { await download() } } label: { Label(isDownloading ? "下载并校验中…" : "获取 / 下载 DEB", systemImage: "arrow.down.circle") }
                        .disabled(isDownloading || downloader == nil || downloadDirectory == nil)
                }
                if let associationPublishStatus { Text(associationPublishStatus).font(.footnote).foregroundColor(.secondary) }
                if let status { Text(status).font(.footnote).foregroundColor(.secondary) }
            }
        }
        .listStyle(.insetGrouped).navigationTitle(package.name ?? package.packageIdentifier).navigationBarTitleDisplayMode(.inline)
        .confirmationDialog("确认\(pendingAction == .install ? "安装" : pendingAction == .update ? "更新" : "重新安装")？", isPresented: $showingActionConfirmation, titleVisibility: .visible) {
            Button("确认执行") { if let downloadedURL { onInstall(downloadedURL, package, pendingAction) } }
            Button("取消", role: .cancel) {}
        } message: { Text("\(package.packageIdentifier) · \(package.version) · \(package.architecture)\n确认后开始安装流程。") }
        .confirmationDialog("确认更新 Managed Package？", isPresented: $showingManagedUpdateConfirmation, titleVisibility: .visible) {
            Button("确认更新") {
                guard let managed = matchedManagedPackage, let managedUpdateWorkflow else { return }
                Task {
                    isUpdatingManaged = true
                    defer { isUpdatingManaged = false }
                    do {
                        _ = try await managedUpdateWorkflow.update(package: managed, from: package,
                            userConfirmed: true)
                        status = "Managed 插件包更新已完成。"
                        await onManagedMutation()
                    } catch { status = error.localizedDescription }
                }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将使用 Managed 方式更新已通过兼容性和文件归属检查的插件包。")
        }
        .confirmationDialog("确认卸载 \(package.packageIdentifier)？", isPresented: $showingUninstallConfirmation, titleVisibility: .visible) {
            Button("确认卸载", role: .destructive) { if let matchedDPKGPackage { onUninstall(matchedDPKGPackage) } }
            Button("取消", role: .cancel) {}
        } message: { Text(matchedDPKGPackage?.essential == true ? "系统关键软件包受保护，不能卸载。" : "将通过系统包管理器卸载，InjectManager 不会直接删除软件包文件。") }
        .task(id: package.id) { await publishLocalAssociationIfAvailable() }
    }
    private func publishLocalAssociationIfAvailable() async {
        guard let e9CatalogPublisher, let e9ManagedIdentityReader else {
            associationPublishStatus = "本机库存核对服务未就绪，安装入口暂时关闭。"
            return
        }
        do {
            let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
            let association = try await RepositoryLocalPackageStateService().associationAndPublish(for: package,
                managedPackageReader: e9ManagedIdentityReader, publisher: e9CatalogPublisher,
                revision: revision, correlationID: "e9-local-association-\(package.id)-\(revision)")
            persistedAssociation = association
            associationPublishStatus = "本机安装状态已更新。"
        } catch { associationPublishStatus = "本机关联发布失败：\(error.localizedDescription)" }
    }
    private func download() async {
        guard let downloader, let downloadDirectory else { return }
        isDownloading = true; defer { isDownloading = false }
        do {
            downloadedURL = try await downloader.download(package, to: downloadDirectory)
            status = "下载完成，文件大小与 SHA-256 校验通过。"
        } catch { status = error.localizedDescription }
    }
}

private struct RepositoryEditorSheet: View {
    @Environment(\.dismiss) private var dismiss
    let repository: RepositoryRecord?
    let onSave: (RepositoryRecord) -> Void
    @State private var name: String
    @State private var baseURL: String
    @State private var distribution: String
    @State private var components: String
    @State private var keyringPath: String
    @State private var keyFingerprint: String
    @State private var isEnabled: Bool
    @State private var errorMessage: String?

    init(repository: RepositoryRecord?, onSave: @escaping (RepositoryRecord) -> Void) {
        self.repository = repository; self.onSave = onSave
        _name = State(initialValue: repository?.name ?? "")
        _baseURL = State(initialValue: repository?.baseURL ?? "")
        _distribution = State(initialValue: repository?.distribution ?? "")
        _components = State(initialValue: repository?.components.joined(separator: " ") ?? "main")
        _keyringPath = State(initialValue: repository?.trustedKeyringPath ?? "")
        _keyFingerprint = State(initialValue: repository?.trustedKeyFingerprint ?? "")
        _isEnabled = State(initialValue: repository?.isEnabled ?? true)
    }
    var body: some View {
        NavigationView {
            Form {
                Section("软件源") {
                    TextField("名称", text: $name)
                    TextField("HTTPS 地址（仓库根目录）", text: $baseURL).keyboardType(.URL).textInputAutocapitalization(.never)
                    TextField("Distribution / Suite（留空为 Flat）", text: $distribution).textInputAutocapitalization(.never)
                    TextField("Components（空格分隔）", text: $components).textInputAutocapitalization(.never)
                    TextField("Keyring 文件路径（可稍后导入）", text: $keyringPath).textInputAutocapitalization(.never)
                    TextField("固定签名者完整指纹（40/64 位十六进制）", text: $keyFingerprint).textInputAutocapitalization(.characters).autocorrectionDisabled(true)
                    Toggle("启用软件源", isOn: $isEnabled)
                }
                if let errorMessage { Text(errorMessage).foregroundColor(.red) }
                Section { Text("支持 Flat 仓库，以及 dists/<suite>/<component>/binary-<architecture>/Packages* 结构。只有通过 Release 签名和索引 SHA-256 校验的目录才可浏览/获取。")
                    .font(.footnote).foregroundColor(.secondary) }
            }
            .navigationTitle(repository == nil ? "添加软件源" : "编辑软件源")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("取消") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) { Button("保存") { save() } }
            }
        }
    }
    private func save() {
        let normalizedFingerprint = keyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        guard normalizedFingerprint.isEmpty || normalizedFingerprint.range(of: "^(?:[A-F0-9]{40}|[A-F0-9]{64})$", options: .regularExpression) != nil else { errorMessage = "签名者指纹必须是完整的 40 或 64 位十六进制指纹。"; return }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              let url = URL(string: baseURL.trimmingCharacters(in: .whitespacesAndNewlines)),
              url.scheme?.lowercased() == "https", url.host != nil, url.user == nil, url.password == nil,
              url.query == nil, url.fragment == nil else { errorMessage = "请填写名称及有效的 HTTPS 仓库根地址。"; return }
        let suite = distribution.trimmingCharacters(in: .whitespacesAndNewlines)
        guard suite.isEmpty || (suite.range(of: "^[A-Za-z0-9._+/-]+$", options: .regularExpression) != nil && !suite.hasPrefix("/") && !suite.split(separator: "/").contains("..")) else { errorMessage = "Distribution 格式无效。"; return }
        let selectedComponents = components.split(whereSeparator: \.isWhitespace).map(String.init)
        guard selectedComponents.allSatisfy({ $0.range(of: "^[A-Za-z0-9._+/-]+$", options: .regularExpression) != nil && !$0.hasPrefix("/") && !$0.split(separator: "/").contains("..") }) else { errorMessage = "Components 格式无效。"; return }
        let value = RepositoryRecord(id: repository?.id ?? UUID(), name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            baseURL: url.absoluteString, distribution: suite, components: selectedComponents.isEmpty ? ["main"] : selectedComponents,
            isEnabled: isEnabled, trustedKeyringPath: keyringPath.isEmpty ? nil : keyringPath, trustedKeyFingerprint: keyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines).uppercased().isEmpty ? nil : keyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
            lastRefresh: repository?.lastRefresh, refreshState: repository?.refreshState ?? "never", lastError: repository?.lastError,
            keyringSHA256: repository?.keyringSHA256, verifiedReleaseSHA256: repository?.verifiedReleaseSHA256, verifiedIndexPath: repository?.verifiedIndexPath, verifiedReleaseFields: repository?.verifiedReleaseFields, verifiedSignerFingerprint: repository?.verifiedSignerFingerprint)
        onSave(value); dismiss()
    }
}

private struct InventorySearchField: View {
    @Binding var text: String
    let prompt: String
    var body: some View {
        HStack(spacing: 9) {
            Image(systemName: "magnifyingglass").foregroundColor(.secondary)
            TextField(prompt, text: $text).textInputAutocapitalization(.never).autocorrectionDisabled(true)
            if !text.isEmpty { Button { text = "" } label: { Image(systemName: "xmark.circle.fill").foregroundColor(.secondary) } }
        }
        .padding(.horizontal, 12).padding(.vertical, 10)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 11, style: .continuous))
        .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
        .listRowSeparator(.hidden)
    }
}

private struct SettingsInventoryPage: View {
    @ObservedObject var store: InventoryPresentationStore
    @State private var selectedRecoveryReport: CrossStoreReconciliationReport?
    @State private var showRecoveryConfirmation = false
    private var productName: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String ?? "InjectManager" }
    private var version: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "未知" }
    private var build: String { Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "未知" }
    private var architecture: String {
        #if arch(arm64e)
        return "arm64e"
        #elseif arch(arm64)
        return "arm64"
        #elseif arch(x86_64)
        return "x86_64"
        #else
        return "未知"
        #endif
    }
    var body: some View {
        List {
            Section("通用") {
                Picker("语言", selection: Binding(get: { store.userSettings.language }, set: { value in Task { await store.updateSettings { $0.language = value } } })) {
                    ForEach(AppLanguagePreference.allCases, id: \.self) { Text($0.displayName).tag($0) }
                }
                Toggle("显示系统应用", isOn: Binding(get: { store.userSettings.applicationDisplay.showSystemApplications }, set: { value in Task { await store.updateSettings { $0.applicationDisplay.showSystemApplications = value } } }))
                    .disabled(store.isSavingSettings)
            }
            Section("注入链路设置") {
                Toggle("完整软件类 DEB：转换失败后转交 RootHide Patcher", isOn: debBinding(\.completeSoftwareConversionFailureToRootHidePatcher))
                Toggle("完整插件类 DEB：转换失败后自身安装", isOn: debBinding(\.completePluginConversionFailureToManaged))
                Toggle("未知类型 DEB：交系统管包安装", isOn: debBinding(\.unknownDEBToDPKG))
                Text("以上开关只保存用户策略，不负责识别 DEB、决定路由或执行安装。转换成功的完整 DEB 始终交系统 DPKG。自身安装仍须通过 Managed Package 准入检查。")
                    .font(.footnote).foregroundColor(.secondary)
                if store.isSavingSettings { ProgressView("保存设置…") }
            }.disabled(store.isSavingSettings)
            Section("Managed Package · 跨存储恢复与对账") {
                Button { Task { await store.refreshReconciliation() } } label: {
                    Label("刷新待对账事务", systemImage: "arrow.clockwise")
                }
                if let status = store.recoveryStatus {
                    Text(status).font(.footnote).foregroundColor(.secondary)
                }
                if store.reconciliationReports.isEmpty {
                    Text("当前没有待处理的对账报告。").foregroundColor(.secondary)
                }
                ForEach(store.reconciliationReports, id: \.journalID) { report in
                    VStack(alignment: .leading, spacing: 7) {
                        Text(report.packageIdentifier).font(.headline)
                        Text("Journal：\(report.journalID)").font(.caption2).textSelection(.enabled)
                        HStack {
                            Text(report.outcome.rawValue).font(.caption).foregroundColor(report.outcome == .committedConsistent || report.outcome == .preCommitConsistent ? .green : .orange)
                            Spacer()
                            Text("检查 \(report.checkedPathCount) 个路径").font(.caption2).foregroundColor(.secondary)
                        }
                        Text(report.diagnostic).font(.footnote).foregroundColor(.secondary)
                        if !report.mismatchedPaths.isEmpty {
                            DisclosureGroup("不匹配路径（\(report.mismatchedPaths.count)）") {
                                ForEach(report.mismatchedPaths, id: \.self) { path in
                                    Text(path).font(.caption2).textSelection(.enabled)
                                }
                            }
                        }
                        if report.outcome == .committedConsistent || report.outcome == .preCommitConsistent {
                            Button(report.outcome == .committedConsistent ? "确认新版本已提交" : "确认更新未提交") {
                                selectedRecoveryReport = report
                                showRecoveryConfirmation = true
                            }.buttonStyle(.borderedProminent)
                        } else {
                            Label("证据冲突：仅提供诊断，不开放状态确认", systemImage: "exclamationmark.triangle")
                                .font(.caption).foregroundColor(.orange)
                        }
                    }.padding(.vertical, 5)
                }
            }
            Section("Package Actions · InstallJob 历史") {
                Button { Task { await store.loadRecentJobs() } } label: { Label("刷新任务历史", systemImage: "arrow.clockwise") }
                if store.recentJobs.isEmpty { Text("暂无任务记录。") .foregroundColor(.secondary) }
                ForEach(store.recentJobs) { job in
                    NavigationLink { InstallJobHistoryDetail(job: job) } label: {
                        VStack(alignment: .leading, spacing: 4) {
                            HStack { Text(job.operation.rawValue).font(.headline); Spacer(); Text(job.state.rawValue).font(.caption).foregroundColor(job.state == .completed ? .green : .secondary) }
                            Text(job.id.rawValue).font(.caption2).foregroundColor(.secondary).textSelection(.enabled)
                            Text("创建：\(job.createdAt.formatted(date: .abbreviated, time: .shortened)) · 更新：\(job.updatedAt.formatted(date: .abbreviated, time: .shortened))").font(.caption2).foregroundColor(.secondary)
                            if let failure = job.lastFailureCode { Text("诊断：\(failure)").font(.caption2).foregroundColor(.orange) }
                        }.padding(.vertical, 3)
                    }
                }
            }
            Section("关于") {
                DetailRow(title: "软件名称", value: productName)
                DetailRow(title: "作者", value: "yifen")
                DetailRow(title: "版本与 Build", value: "\(version) (\(build))")
                DetailRow(title: "系统架构", value: architecture)
                if let website = URL(string: "https://yfen.cn/InjectManager") {
                    Link(destination: website) {
                        HStack {
                            Text("官网")
                            Spacer()
                            Text("yfen.cn/InjectManager").font(.footnote).foregroundColor(.secondary)
                            Image(systemName: "arrow.up.right.square").foregroundColor(.secondary)
                        }
                    }
                }
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("设置")
        .confirmationDialog("确认对账结果？", isPresented: $showRecoveryConfirmation, titleVisibility: .visible) {
            if let report = selectedRecoveryReport {
                if report.outcome == .committedConsistent {
                    Button("确认新版本已提交") { Task { await store.resolveReconciliation(report, as: .committed) } }
                } else if report.outcome == .preCommitConsistent {
                    Button("确认更新未提交") { Task { await store.resolveReconciliation(report, as: .preCommitRolledBack) } }
                }
            }
            Button("取消", role: .cancel) { selectedRecoveryReport = nil }
        } message: {
            Text("系统将重新读取 Journal、Manifest、Receipt 和实际文件摘要。此操作只确认事务状态，不会写入、覆盖或回滚文件。")
        }
    }
    private func debBinding(_ keyPath: WritableKeyPath<DEBInstallationPolicySettings, Bool>) -> Binding<Bool> {
        Binding(get: { store.userSettings.debInstallation[keyPath: keyPath] }, set: { value in
            Task { await store.updateSettings { $0.debInstallation[keyPath: keyPath] = value } }
        })
    }
}
private struct InstallJobHistoryDetail: View {
    let job: InstallJob
    var body: some View {
        List {
            Section("任务身份") {
                DetailRow(title: "任务 ID", value: job.id.rawValue)
                DetailRow(title: "操作", value: job.operation.rawValue)
                DetailRow(title: "状态", value: job.state.rawValue)
                DetailRow(title: "修订", value: String(job.revision))
            }
            Section("时间") {
                DetailRow(title: "创建时间", value: job.createdAt.formatted(date: .complete, time: .standard))
                DetailRow(title: "更新时间", value: job.updatedAt.formatted(date: .complete, time: .standard))
            }
            Section("诊断") {
                DetailRow(title: "最后失败代码", value: job.lastFailureCode ?? "无")
                Text("任务历史为持久化状态记录。处于待对账状态的任务不会因 UI 显示成功或重新打开页面而自动变为完成。")
                    .font(.footnote).foregroundColor(.secondary)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle("任务详情")
        .navigationBarTitleDisplayMode(.inline)
    }
}

private func ownershipTitle(_ owner: InventoryOwnership) -> String {
    switch owner {
    case .packageManager: return "DPKG"
    case .injectManager: return "Managed"
    case .unknown: return "本地"
    }
}
private func packageKindTitle(_ kind: InventoryPackageKind) -> String {
    switch kind {
    case .dpkgPackage: return "DPKG 软件包"
    case .managedPackage: return "Managed 插件包"
    case .looseComponent, .unknown: return "本地组件"
    }
}
private struct DetailRow: View {
    let title: String; let value: String
    var body: some View { VStack(alignment: .leading, spacing: 3) { Text(title).font(.caption).foregroundColor(.secondary); Text(value).font(.body).textSelection(.enabled) } }
}
#endif
