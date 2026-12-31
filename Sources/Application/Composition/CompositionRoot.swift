import Foundation
#if canImport(SwiftUI)
import SwiftUI
#endif

/// The single dependency composition point. Presentation receives use cases, never infrastructure adapters.
public struct ApplicationCompositionRoot: Sendable {
    public let installJobs: InstallJobOrchestrator
    public let e1BinaryEvidence: E1InputBinaryEvidenceUseCase
    public let e2BinaryEvidence: E2ConversionBinaryEvidenceUseCase
    public let e3BinaryEvidence: E3PluginBinaryEvidenceUseCase
    public let e4BinaryEvidence: E4ApplicationBinaryEvidenceUseCase
    public let e3PluginAnalysis: E3PluginAnalysisService
    public let e4ApplicationAnalysis: E4ApplicationAnalysisService
    public let e5BinaryEvidence: E5PlistConfigurationBinaryEvidenceUseCase
    public let e6BinaryEvidence: E6ManagedInstallationBinaryEvidenceUseCase
    public let e7BinaryEvidence: E7EnvironmentBinaryEvidenceUseCase
    public let e8BinaryEvidence: E8InventoryBinaryEvidenceUseCase
    public let e9BinaryEvidence: E9RepositoryBinaryEvidenceUseCase
    public let e5Compatibility: CompatibilityConfigurationService
    public let e5ConfigurationDeployment: CompatibilityConfigurationDeploymentCoordinator
    public let e6Deployment: E6PackageDeploymentService
    public let e6ManagedPackageInstaller: E6ManagedPackageInstaller
    public let e6ManagedPackageLifecycle: E6ManagedPackageLifecycleService
    public let e6ManagedPackageRepository: E6ManagedPackageRepositoryCoordinator
    public let generatedPlistRegistry: GeneratedPlistRegistryService
    public let managedPackagePreparation: ManagedPackagePreparationService
    public let managedPackageWorkflow: ManagedPackageInstallWorkflow
    public let managedPackageLifecycleWorkflow: ManagedPackageLifecycleWorkflow
    public let managedRepositoryUpdateWorkflow: ManagedRepositoryUpdateWorkflow?
    public let managedInjectionDirectory: URL?
    public let e6LifecycleJournal: PropertyListE6LifecycleJournalStore
    public let managedPackageRecoveryCoordinator: ManagedPackageRecoveryCoordinator?
    public let e6DPKGInstallation: E6DPKGPackageInstallationService
    public let packageActions: PackageActionService
    public let dpkgCrashRecoveryCoordinator: DPKGCrashRecoveryCoordinator
    public let e7Environment: EnvironmentProfileService
    public let inventory: InventoryManagementService
    public let e1InputIntake: E1InputIntakeService
    public let e1PackageAnalysis: E1PackageAnalysisService
    public let debPayloadExtractor: DEBArchiveValidator
    public let dpkgPathOwnershipInspector: DPKGFileOwnershipInspector
    public let debRouting: DEBRoutingPolicyService
    public let e2ConversionArchitecture: E2ConversionArchitectureService
    public let e2EvidencePersistence: E2EvidencePersistenceService
    public let e2Preflight: E2PreflightWorkflow
    public let e2ProductionEvidenceProvider: E2ProductionEvidenceProvider
    public let userSettings: UserSettingsService
    public let e9RepositoryCatalog: SQLiteRepositoryCatalogRepository
    public let e9RepositoryRefresh: RepositoryIndexRefreshService
    public let e9RepositoryBrowsing: RepositoryBrowsingService
    public let e9PackageDownloader: RepositoryPackageDownloadService
    public let e9DownloadDirectory: URL
    public let stagingRoot: URL
    public let generatedFiltersDirectory: URL
    public let sharedBusinessData: SharedBusinessDataAccessService
    public let sharedBusinessDataLifecycle: any SharedBusinessDataLifecycleManaging
    public let businessDataInvalidationCoordinator: BusinessDataInvalidationCoordinator
    public let businessDataPublishers: [BusinessDataDomain: BusinessDataDomainPublisher]
    public let businessDataRepositoryAdapters: BusinessDataRepositoryAdapterRegistry
    public let businessDataConsumers: BusinessDataConsumerRegistry
    public let e8InventoryPublisher: E8InventoryRepositoryPublisher
    public let e9RepositoryCatalogPublisher: E9RepositoryCatalogPublisher
    public let e9ManagedPackageIdentityReader: E9ManagedPackageIdentityReader
    public let e9CatalogLifecycleCoordinator: E9CatalogLifecycleCoordinator
    private let e6LegacyManagedPackageMigrationSources: [URL]
    private let e6LegacyManagedPackageImporter: any E6ManagedPackageLegacyImporting

    public init(databaseURL: URL, systemWriter: any E6SystemWritePort = UnavailableSystemWriteAdapter(),
                dpkgManager: any E6DPKGPackageManagerPort = UnavailableDPKGPackageManagerAdapter(),
                binaryCore: any BinaryIntelligenceCorePort = DefaultBinaryIntelligenceCore(),
                environmentDetector: any DeviceEnvironmentDetecting = DeviceEnvironmentDetector(),
                frameworkDetector: any InjectionFrameworkDetecting = InjectionFrameworkDetectorService(),
                pathDetector: any InjectionPathDetecting = InjectionPathDiscoveryService(),
                platformIdentityProvider: any PlatformEnvironmentIdentifying = PlatformEnvironmentProbe(),
                filterRewriteAuthorization: FilterRewriteAuthorization = .unavailable,
                repositorySignatureVerifier: any RepositorySignatureVerifying = UnavailableRepositorySignatureVerifier(),
                managedInjectionDirectory: URL? = nil) throws {
        let storageRoot = databaseURL.deletingLastPathComponent()
        let jobURL = storageRoot.appendingPathComponent("E6InstallJobs.sqlite")
        let e2URL = storageRoot.appendingPathComponent("E2Conversion.sqlite")
        let e8URL = storageRoot.appendingPathComponent("E8Inventory.sqlite")
        let e6ManagedURL = storageRoot.appendingPathComponent("E6ManagedPackageAuthority.sqlite")
        let previousE6ManagedURL = storageRoot.appendingPathComponent("E6ManagedPackages.sqlite")
        let e9URL = storageRoot.appendingPathComponent("E9Repository.sqlite")
        let e5URL = storageRoot.appendingPathComponent("E5GeneratedPlist.sqlite")
        let e3URL = storageRoot.appendingPathComponent("E3PluginAnalysis.sqlite")
        let e4URL = storageRoot.appendingPathComponent("E4ApplicationAnalysis.sqlite")
        let jobRepository = try SQLiteInstallJobRepository(databaseURL: jobURL)
        try SQLiteDomainStoreMigration.copyTables(from: databaseURL, to: jobURL, domain: "E6-install-jobs-v1", tables: ["install_jobs", "install_job_transitions"])
        let e2Repository = try SQLiteE2EvidenceRepository(databaseURL: e2URL)
        try SQLiteDomainStoreMigration.copyTables(from: databaseURL, to: e2URL, domain: "E2-evidence-v1", tables: ["e2_evidence_records"])
        let sharedBusinessDataURL = storageRoot.appendingPathComponent("SharedBusinessData.sqlite")
        let sharedBusinessDataStore = try SQLiteSharedBusinessDataStore(databaseURL: sharedBusinessDataURL)
        self.sharedBusinessData = SharedBusinessDataAccessService(store: sharedBusinessDataStore)
        self.sharedBusinessDataLifecycle = sharedBusinessDataStore
        self.businessDataConsumers = BusinessDataConsumerRegistry(access: self.sharedBusinessData)
        self.businessDataPublishers = Dictionary(uniqueKeysWithValues: BusinessDataDomain.allCases.map {
            ($0, BusinessDataDomainPublisher(owner: $0, store: sharedBusinessDataStore))
        })
        let adapterRegistry = BusinessDataRepositoryAdapterRegistry(publishers: self.businessDataPublishers)
        self.businessDataRepositoryAdapters = adapterRegistry
        guard let e1Adapter = adapterRegistry.adapter(for: .e1InputProcessing),
              let e2Adapter = adapterRegistry.adapter(for: .e2Conversion),
              let e5Adapter = adapterRegistry.adapter(for: .e5CompatibilityConfiguration),
              let e7Adapter = adapterRegistry.adapter(for: .e7EnvironmentManagement),
              let e6Adapter = adapterRegistry.adapter(for: .e6InstallationDeployment),
              let e8Adapter = adapterRegistry.adapter(for: .e8Inventory),
              let e9Adapter = adapterRegistry.adapter(for: .e9Repository),
              let e9Reader = self.businessDataConsumers.reader(for: .e9Repository),
              let e2Reader = self.businessDataConsumers.reader(for: .e2Conversion),
              let e8Reader = self.businessDataConsumers.reader(for: .e8Inventory),
              let e6Reader = self.businessDataConsumers.reader(for: .e6InstallationDeployment) else {
            throw SharedBusinessDataError.invalidContract
        }
        self.e8InventoryPublisher = E8InventoryRepositoryPublisher(adapter: e8Adapter)
        let e9RepositoryPublisher = E9RepositoryCatalogPublisher(adapter: e9Adapter)
        self.e9RepositoryCatalogPublisher = e9RepositoryPublisher
        // E6 has a dedicated Repository implementation and schema. The previous Build84
        // SQLiteInventoryRepository-backed E6 store is treated only as a migration source.
        let e6ManagedRepository = try SQLiteE6ManagedPackageRepository(databaseURL: e6ManagedURL)
        self.e6LegacyManagedPackageImporter = e6ManagedRepository
        var migrationSources: [URL] = []
        if try SQLiteDomainStoreMigration.hasRows(at: databaseURL, table: "managed_packages") { migrationSources.append(databaseURL) }
        if try SQLiteDomainStoreMigration.hasRows(at: e8URL, table: "managed_packages") {
            let snapshotDirectory = storageRoot.appendingPathComponent("E6MigrationSources", isDirectory: true)
            let snapshot = snapshotDirectory.appendingPathComponent("E8Inventory-Build84-Legacy.sqlite")
            try SQLiteDomainStoreMigration.createConsistentSnapshot(from: e8URL, to: snapshot)
            migrationSources.append(snapshot)
        }
        if try SQLiteDomainStoreMigration.hasRows(at: previousE6ManagedURL, table: "managed_packages") {
            migrationSources.append(previousE6ManagedURL)
        }
        self.e6LegacyManagedPackageMigrationSources = migrationSources

        let inventoryRepository = try SQLiteInventoryRepository(databaseURL: e8URL, managedPackageProjectionOnly: true)
        let inventoryTables = ["inventory_schema_migrations", "inventory_dpkg_packages", "inventory_applications", "inventory_plugins",
            "inventory_plugin_components", "inventory_plugin_associations", "inventory_plugin_relations", "inventory_scans",
            "inventory_scan_batch_commits", "inventory_scan_warnings", "plugin_injection_settings", "package_injection_settings",
            "package_setting_migration_conflicts", "filter_policy_baselines", "filter_policy_deployments", "application_plugin_settings"]
        try SQLiteDomainStoreMigration.copyTables(from: databaseURL, to: e8URL, domain: "E8-inventory-v2", tables: inventoryTables)
        let e6SharedPublisher = E6ManagedPackageSharedDataPublisher(repository: e6ManagedRepository, adapter: e6Adapter)
        let managedPackageRepository = E6ManagedPackageRepositoryCoordinator(
            authoritative: e6ManagedRepository, projection: inventoryRepository, sharedPublisher: e6SharedPublisher)
        self.e6ManagedPackageRepository = managedPackageRepository
        let e9ManagedIdentityReader = E9ManagedPackageIdentityReader(reader: e9Reader)
        self.e9ManagedPackageIdentityReader = e9ManagedIdentityReader
        let repositoryCatalog = try SQLiteRepositoryCatalogRepository(databaseURL: e9URL)
        try SQLiteDomainStoreMigration.copyTables(from: databaseURL, to: e9URL, domain: "E9-repository-v1", tables: ["e9_schema_migrations", "e9_repositories", "e9_repository_packages"])
        let settingsURL = databaseURL.deletingLastPathComponent().appendingPathComponent("user-settings.plist")
        let settingsRepository = PropertyListUserSettingsRepository(fileURL: settingsURL)
        let stagingRoot = databaseURL.deletingLastPathComponent().appendingPathComponent("StagedInputs", isDirectory: true)
        self.stagingRoot = stagingRoot
        self.generatedFiltersDirectory = databaseURL.deletingLastPathComponent().appendingPathComponent("GeneratedFilters", isDirectory: true)
        self.userSettings = UserSettingsService(repository: settingsRepository, sharedPublisher: e8Adapter)
        self.e9RepositoryCatalog = repositoryCatalog
        let e9CatalogLifecycle = E9CatalogLifecycleCoordinator(catalog: repositoryCatalog, reader: e9Reader,
            identityReader: e9ManagedIdentityReader, publisher: e9RepositoryPublisher)
        self.e9CatalogLifecycleCoordinator = e9CatalogLifecycle
        self.e9RepositoryRefresh = RepositoryIndexRefreshService(verifier: repositorySignatureVerifier)
        self.e9RepositoryBrowsing = RepositoryBrowsingService()
        self.e9PackageDownloader = RepositoryPackageDownloadService()
        let downloadDirectory = databaseURL.deletingLastPathComponent().appendingPathComponent("RepositoryDownloads", isDirectory: true)
        self.e9DownloadDirectory = downloadDirectory
        self.debRouting = DEBRoutingPolicyService(settings: settingsRepository, decisionRoot: stagingRoot)
        let e2Architecture = E2ConversionArchitectureService()
        let e2Persistence = E2EvidencePersistenceService(repository: e2Repository, publisher: e2Adapter, installJobs: jobRepository)
        self.e2ConversionArchitecture = e2Architecture
        self.e2EvidencePersistence = e2Persistence
        self.e2Preflight = E2PreflightWorkflow(architecture: e2Architecture, persistence: e2Persistence)
        self.installJobs = InstallJobOrchestrator(repository: jobRepository)
        let bicDatabaseURL = databaseURL.deletingLastPathComponent().appendingPathComponent("BICSharedTechnical.sqlite")
        let bicEvidenceRepository = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: bicDatabaseURL)
        let bicAnalysisPolicy = BinaryIntelligenceAnalysisPolicy()
        let binaryRequestCoordinator = BinaryIntelligenceRequestCoordinator(core: binaryCore,
            evidenceRepository: bicEvidenceRepository, analysisPolicy: bicAnalysisPolicy)
        let e9AssociationRefresh: @Sendable () async throws -> Void = { [e9CatalogLifecycle] in
            try await e9CatalogLifecycle.refreshAfterInventorySnapshot()
        }
        let e6ReconcileForE8: @Sendable () async throws -> ManagedPackageReconciliationReport = {
            try await managedPackageRepository.reconcileManagedPackages()
        }
        self.inventory = InventoryManagementService(repository: inventoryRepository, environmentDetector: environmentDetector,
            binaryDiscovery: DefaultInventoryBinaryDiscovery(gateway: binaryRequestCoordinator, policy: bicAnalysisPolicy),
            e8Publisher: self.e8InventoryPublisher, e6SharedDataReader: e8Reader, e7SharedDataReader: e8Reader,
            managedPackageReconciliation: e6ReconcileForE8, afterCommittedSnapshot: e9AssociationRefresh)
        self.e1InputIntake = E1InputIntakeService(stagingRoot: stagingRoot, jobs: self.installJobs, publisher: e1Adapter)
        self.e1PackageAnalysis = E1PackageAnalysisService(binaryEvidenceProvider: binaryRequestCoordinator,
            dyldCacheGateway: binaryRequestCoordinator, jobs: self.installJobs, publisher: e1Adapter)
        self.debPayloadExtractor = DEBArchiveValidator(binaryEvidenceProvider: binaryRequestCoordinator)
        self.dpkgPathOwnershipInspector = DPKGFileOwnershipInspector()
        self.e1BinaryEvidence = E1InputBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e2BinaryEvidence = E2ConversionBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e2ProductionEvidenceProvider = E2ProductionEvidenceProvider(bicEvidence: self.e2BinaryEvidence, sharedBusinessData: e2Reader)
        self.e3BinaryEvidence = E3PluginBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e4BinaryEvidence = E4ApplicationBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        guard let e3Adapter = adapterRegistry.adapter(for: .e3PluginAnalysis),
              let e4Adapter = adapterRegistry.adapter(for: .e4ApplicationAnalysis),
              let e3Reader = self.businessDataConsumers.reader(for: .e3PluginAnalysis),
              let e4Reader = self.businessDataConsumers.reader(for: .e4ApplicationAnalysis) else {
            throw SharedBusinessDataError.invalidContract
        }
        let e3Repository = try SQLiteE3PluginAnalysisRepository(databaseURL: e3URL)
        let e4Repository = try SQLiteE4ApplicationAnalysisRepository(databaseURL: e4URL)
        self.e3PluginAnalysis = E3PluginAnalysisService(repository: e3Repository, inventoryReader: e3Reader,
            binary: self.e3BinaryEvidence, publisher: e3Adapter)
        self.e4ApplicationAnalysis = E4ApplicationAnalysisService(repository: e4Repository, inventoryReader: e4Reader,
            binary: self.e4BinaryEvidence, publisher: e4Adapter)
        self.e5BinaryEvidence = E5PlistConfigurationBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e6BinaryEvidence = E6ManagedInstallationBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e7BinaryEvidence = E7EnvironmentBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e8BinaryEvidence = E8InventoryBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e9BinaryEvidence = E9RepositoryBinaryEvidenceUseCase(coordinator: binaryRequestCoordinator)
        self.e6Deployment = E6PackageDeploymentService(writer: systemWriter)
        self.e6DPKGInstallation = E6DPKGPackageInstallationService(manager: dpkgManager)
        self.packageActions = PackageActionService(jobs: self.installJobs, dpkg: self.e6DPKGInstallation, manager: dpkgManager, inventory: self.inventory)
        self.dpkgCrashRecoveryCoordinator = DPKGCrashRecoveryCoordinator(jobs: self.installJobs, manager: dpkgManager, inventory: self.inventory)
        guard let e5Reader = self.businessDataConsumers.reader(for: .e5CompatibilityConfiguration) else {
            throw SharedBusinessDataError.invalidContract
        }
        let e8FilterPolicyService = E8FilterPolicyService(persistence: inventoryRepository, publisher: e8Adapter)
        self.e5Compatibility = CompatibilityConfigurationService(
            rewriteAuthorization: filterRewriteAuthorization, sharedInventoryReader: e5Reader,
            // E5 uses its own universal reader for every domain's projections. The reader's
            // requester identity is E5; producer identity is selected only by query.owner.
            sharedPluginAnalysisReader: e5Reader, sharedApplicationAnalysisReader: e5Reader,
            sharedEnvironmentReader: e5Reader, sharedDataPublisher: e5Adapter,
            e8FilterPolicyService: e8FilterPolicyService)
        self.e5ConfigurationDeployment = CompatibilityConfigurationDeploymentCoordinator(
            preparation: self.e5Compatibility, deployment: self.e6Deployment)
        self.e7Environment = EnvironmentProfileService(environmentDetector: environmentDetector,
                                                       frameworkDetector: frameworkDetector, pathDetector: pathDetector,
                                                       platformIdentityProvider: platformIdentityProvider,
                                                       publisher: e7Adapter)
        let lifecycleJournal = PropertyListE6LifecycleJournalStore(root: storageRoot.appendingPathComponent("E6LifecycleJournal", isDirectory: true))
        self.e6LifecycleJournal = lifecycleJournal
        self.e6ManagedPackageInstaller = E6ManagedPackageInstaller(
            deployment: self.e6Deployment, registrar: managedPackageRepository,
            environmentAdmission: self.e7Environment, environmentSnapshotProvider: self.e7Environment,
            dpkgPathOwnershipInspector: self.dpkgPathOwnershipInspector, journal: lifecycleJournal,
            publisher: e6Adapter)
        self.e6ManagedPackageLifecycle = E6ManagedPackageLifecycleService(deployment: self.e6Deployment,
            journal: lifecycleJournal, publisher: e6Adapter)
        if let managedInjectionDirectory {
            let evidence = ManagedDeploymentFileEvidenceAdapter(allowedRoot: managedInjectionDirectory)
            self.managedPackageRecoveryCoordinator = ManagedPackageRecoveryCoordinator(
                lifecycle: self.e6ManagedPackageLifecycle, journal: lifecycleJournal,
                managedPackageRepository: managedPackageRepository, jobs: self.installJobs,
                verifier: CrossStoreReconciliationVerifier(files: evidence))
        } else {
            self.managedPackageRecoveryCoordinator = nil
        }
        let generatedRegistryRepository = try SQLiteGeneratedPlistRegistryRepository(databaseURL: e5URL)
        try SQLiteDomainStoreMigration.copyTables(from: databaseURL, to: e5URL, domain: "E5-generated-plist-v1", tables: ["generated_plist_records"])
        let invalidationRoot = storageRoot.appendingPathComponent("ConsumerInvalidations", isDirectory: true)
        var remainingInvalidationConsumers: [BusinessDataDomain: any BusinessDataInvalidationRecording] = [:]
        for domain in [BusinessDataDomain.e1InputProcessing, .e2Conversion, .e6InstallationDeployment,
                       .e7EnvironmentManagement, .e8Inventory, .e9Repository] {
            let localURL = invalidationRoot.appendingPathComponent("\(domain.rawValue)Invalidations.sqlite")
            remainingInvalidationConsumers[domain] = try SQLiteBusinessDataConsumerInvalidationStore(consumer: domain, databaseURL: localURL)
        }
        let generatedRegistry = GeneratedPlistRegistryService(repository: generatedRegistryRepository, publisher: e5Adapter, stagingRoot: stagingRoot)
        self.generatedPlistRegistry = generatedRegistry
        let preparation = ManagedPackagePreparationService(generatedRegistry: generatedRegistry, e1SharedDataReader: e6Reader)
        self.managedPackagePreparation = preparation
        self.managedPackageWorkflow = ManagedPackageInstallWorkflow(preparation: preparation,
            installer: self.e6ManagedPackageInstaller, jobs: self.installJobs, inventory: self.inventory)
        let lifecycleWorkflow = ManagedPackageLifecycleWorkflow(lifecycle: self.e6ManagedPackageLifecycle,
            managedPackageRepository: managedPackageRepository, inventory: self.inventory, jobs: self.installJobs,
            environmentAdmission: self.e7Environment)
        self.managedPackageLifecycleWorkflow = lifecycleWorkflow
        if let managedInjectionDirectory {
            self.managedRepositoryUpdateWorkflow = ManagedRepositoryUpdateWorkflow(
                downloader: self.e9PackageDownloader, catalog: repositoryCatalog, intake: self.e1InputIntake,
                e1Analysis: self.e1PackageAnalysis, inspector: self.debPayloadExtractor, preparation: preparation,
                lifecycle: lifecycleWorkflow, jobs: self.installJobs, routing: self.debRouting, environment: self.e7Environment,
                dpkgOwnershipInspector: self.dpkgPathOwnershipInspector,
                injectionDirectory: managedInjectionDirectory, downloadDirectory: downloadDirectory)
        } else {
            self.managedRepositoryUpdateWorkflow = nil
        }
        self.managedInjectionDirectory = managedInjectionDirectory?.standardizedFileURL

        // Recovery dispatch is composed only after all owner services are initialized. Each
        // handler invokes that domain's own application workflow; no generic coordinator writes
        // another domain's authority. E3/E4/E5 remain blocked until target-specific evidence is
        // available, rather than treating a stale marker or projection replay as re-analysis.
        let e1Recovery = self.e1InputIntake
        let e2Recovery = self.e2EvidencePersistence
        let e6InstallerRecovery = self.e6ManagedPackageInstaller
        let e6LifecycleRecovery = self.e6ManagedPackageLifecycle
        let e6RecoveryCoordinator = self.managedPackageRecoveryCoordinator
        let e7Recovery = self.e7Environment
        let e8Recovery = self.inventory
        let e8SettingsRecovery = self.userSettings
        let e9LifecycleRecovery = self.e9CatalogLifecycleCoordinator
        let recoveryRegistry = BusinessDataRecoveryRegistry(handlers: [
            .e1InputProcessing: { _ in try await e1Recovery.republishAcceptedManifests(); return .completed },
            .e2Conversion: { _ in try await e2Recovery.republishPersistedRecords(); return .completed },
            .e3PluginAnalysis: { _ in return .blocked },
            .e4ApplicationAnalysis: { _ in return .blocked },
            .e5CompatibilityConfiguration: { _ in return .blocked },
            .e6InstallationDeployment: { context in
                // E8 inventory records are dependency notifications, not interrupted E6
                // transactions. A full E6 journal/DPKG/projection recovery per inventory
                // entity made the first post-scan launch replay the same recovery hundreds
                // of times and could keep the launch gate busy while heating the device.
                if context.event.sourceOwner == .e8Inventory {
                    return .completed
                }
                guard let e6RecoveryCoordinator else { return .blocked }
                _ = try await e6RecoveryCoordinator.recoverAtStartup()
                try await managedPackageRepository.reconcileInventoryProjection()
                try await e6InstallerRecovery.republishAllProjections()
                try await e6LifecycleRecovery.republishAllProjections()
                _ = try await e6LifecycleRecovery.reconcileUnfinishedTransactions()
                return .completed
            },
            .e7EnvironmentManagement: { _ in _ = try await e7Recovery.profileAndPublish(); return .completed },
            .e8Inventory: { _ in _ = try await e8Recovery.scanInventory(); try await e8SettingsRecovery.republishCurrentSettings(); return .completed },
            .e9Repository: { context in
                do {
                    try await e9LifecycleRecovery.refreshAfterInvalidation(sourceOwner: context.event.sourceOwner)
                    return .completed
                } catch RepositoryLocalPackageAssociationError.inventorySnapshotUnavailable {
                    return .blocked
                } catch SharedBusinessDataError.invalidContract {
                    // No committed complete E8 snapshot yet. Keep E9 invalidation durable and
                    // retry after E8 publishes its authoritative inventory marker.
                    return .blocked
                }
            }
        ])
        self.businessDataInvalidationCoordinator = BusinessDataInvalidationCoordinator(
            lifecycle: sharedBusinessDataStore, e3: e3Repository, e4: e4Repository,
            e5: generatedRegistryRepository, remainingConsumers: remainingInvalidationConsumers,
            versionVerifier: BusinessDataDependencyVersionVerifier(reader: self.sharedBusinessData),
            recoveryExecutor: NineDomainRecoveryExecutionRegistry(remainingDomainExecutors: recoveryRegistry),
            recoveryOutcomeRecorders: [
                .e3PluginAnalysis: e3Repository,
                .e4ApplicationAnalysis: e4Repository,
                .e5CompatibilityConfiguration: generatedRegistryRepository
            ])
    }

    #if canImport(SwiftUI)
    /// Creates the production presentation tree with all shared-data dependencies wired.
    /// In particular, E9 detail pages receive the E9-bound universal reader and E9 publisher,
    /// so local associations are persisted rather than remaining view-only calculations.
    public func makeRootView() -> InjectManagerRootView {
        InjectManagerRootView(inventoryService: inventory, inputIntakeService: e1InputIntake,
            inputAnalysisService: e1PackageAnalysis, debRoutingService: debRouting,
            debPayloadExtractor: debPayloadExtractor, dpkgPathOwnershipInspector: dpkgPathOwnershipInspector,
            environmentProfileService: e7Environment,
            e2PreflightWorkflow: e2Preflight, e2ProductionEvidenceProvider: e2ProductionEvidenceProvider,
            configurationDeployment: e5ConfigurationDeployment,
            configurationStagingDirectory: generatedFiltersDirectory, userSettingsService: userSettings,
            repositoryCatalog: e9RepositoryCatalog, repositoryRefresh: e9RepositoryRefresh,
            e9CatalogPublisher: e9RepositoryCatalogPublisher,
            e9ManagedIdentityReader: e9ManagedPackageIdentityReader,
            onE9CatalogMutation: { _ = try? await self.e9CatalogLifecycleCoordinator.processPendingCatalogMutations() },
            repositoryDownloader: e9PackageDownloader, repositoryDownloadDirectory: e9DownloadDirectory,
            managedRepositoryUpdateWorkflow: managedRepositoryUpdateWorkflow,
            managedPackageWorkflow: managedPackageWorkflow, managedInjectionDirectory: managedInjectionDirectory,
            packageActions: packageActions, managedPackageLifecycleWorkflow: managedPackageLifecycleWorkflow,
            installJobs: installJobs, recoveryCoordinator: managedPackageRecoveryCoordinator)
    }
    #endif

    /// Reads E9's authoritative catalog repository and publishes authenticated catalog projections.
    /// Call after repository mutations/refresh commits; remote records remain distinct from E8 inventory.
    public func publishRepositoryCatalogSnapshot() async throws {
        let repositories = try await e9RepositoryCatalog.repositories()
        let activeIDs = Set(repositories.filter { $0.isEnabled && $0.refreshState == "verified" }.map(\.id))
        var packages: [RepositoryPackageRecord] = []
        for repository in repositories where activeIDs.contains(repository.id) {
            packages.append(contentsOf: try await e9RepositoryCatalog.packages(repositoryID: repository.id))
        }
        let revision = UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000))
        try await e9RepositoryCatalogPublisher.publish(repositories: repositories, packages: packages,
            revision: revision, correlationID: "e9-catalog-bootstrap-\(revision)")
        // Bootstrap may run before E8 has produced its first complete inventory snapshot. In
        // that case catalog projections are still available, while dirty generations remain
        // durable and unacknowledged until the next E8 commit.
        try? await e9CatalogLifecycleCoordinator.refreshAfterInventorySnapshot()
    }

    /// Rebuilds E9 associations from E9 catalog authority and the latest complete E8 snapshot.
    public func rebuildRepositoryLocalAssociations() async throws {
        try await e9CatalogLifecycleCoordinator.refreshAfterInventorySnapshot()
    }

    /// Runs the production recovery gate before UI composition. When E7 cannot establish a unique
    /// Managed root, lifecycle journals are still preserved and matching InstallJobs are marked
    /// for reconciliation, but filesystem evidence is not guessed or read from an untrusted path.
    public func recoverAtStartup() async throws -> [CrossStoreReconciliationReport] {
        // Shared projection invalidations are a durable work queue. Never discard unacknowledged
        // events during bootstrap; consumers acknowledge only after successful freshness repair.
        guard try await sharedBusinessDataLifecycle.lifecycleIntegrityCheck() else {
            throw SharedBusinessDataError.integrityFailure
        }
        // Apply persisted consumer invalidations before replaying old analysis/configuration projections.
        _ = try await businessDataInvalidationCoordinator.processPending()
        // Import sources from oldest to newest; Build84's dedicated E6 store wins over
        // Build83 E8 and the Build79 shared primary database when identities overlap.
        for source in e6LegacyManagedPackageMigrationSources {
            _ = try await e6LegacyManagedPackageImporter.importLegacyStore(at: source)
            if source.deletingLastPathComponent().lastPathComponent == "E6MigrationSources" {
                // The durable E6 migration marker now replaces this temporary SQLite snapshot.
                try? FileManager.default.removeItem(at: source)
                try? FileManager.default.removeItem(atPath: source.path + "-wal")
                try? FileManager.default.removeItem(atPath: source.path + "-shm")
            }
        }
        try await e6ManagedPackageRepository.reconcileInventoryProjection()
        try await e1InputIntake.republishAcceptedManifests()
        try await e2EvidencePersistence.republishPersistedRecords()
        try await e3PluginAnalysis.republishPersistedRecords()
        try await e4ApplicationAnalysis.republishPersistedRecords()
        try await generatedPlistRegistry.republishRegisteredRecords()
        try await userSettings.republishCurrentSettings()
        _ = try? await e7Environment.profileAndPublish()
        try await e6ManagedPackageInstaller.republishAllProjections()
        try await e6ManagedPackageLifecycle.republishAllProjections()
        try await publishRepositoryCatalogSnapshot()
        // DPKG intents share the InstallJob SQLite authority; reconcile them before presenting package state.
        _ = try await dpkgCrashRecoveryCoordinator.recoverAtStartup()
        if let managedPackageRecoveryCoordinator {
            return try await managedPackageRecoveryCoordinator.recoverAtStartup()
        }
        _ = try await e6ManagedPackageLifecycle.reconcileUnfinishedTransactions()
        for entry in try await e6ManagedPackageLifecycle.unfinishedTransactions() {
            guard let job = try await installJobs.find(InstallJobID(entry.journalID)), job.state != .needsReconciliation else { continue }
            _ = try await installJobs.apply(.reconciliationRequired(code: "E6_STARTUP_RECOVERY_REQUIRES_VERIFIED_MANAGED_ROOT"), to: job.id)
        }
        return []
    }

    /// Production bootstrap: detect E7 paths first, then compose the direct, short-lived Persona99 writer.
    /// If the environment/path evidence is not unique and verified, retain the fail-closed unavailable writer.
    public static func makeForCurrentEnvironment(
        databaseURL: URL,
        phase: @escaping @Sendable (String) -> Void = { _ in }
    ) async throws -> ApplicationCompositionRoot {
        phase("正在检测越狱环境…")
        let environmentDetector = DeviceEnvironmentDetector()
        let frameworkDetector = InjectionFrameworkDetectorService()
        let pathDetector = InjectionPathDiscoveryService()
        let environment = await environmentDetector.detect()
        phase("正在检测注入框架…")
        let framework = await frameworkDetector.detect(in: environment)
        phase("正在检测注入目录…")
        let paths = await pathDetector.detectPaths(in: environment, framework: framework)
        phase("正在初始化本地数据库与服务…")
        let supportRoot = databaseURL.deletingLastPathComponent()
        let stagingRoot = supportRoot.appendingPathComponent("StagedInputs", isDirectory: true)
        let backupRoot = supportRoot.appendingPathComponent("E6Backups", isDirectory: true)
        if let configuration = try? Persona99ExecutionConfiguration(paths: paths, artifactRoot: stagingRoot, backupRoot: backupRoot) {
            let writer = Persona99E6SystemWriteAdapter(destinationRoots: [configuration.injectionDirectory],
                artifactRoots: [configuration.artifactRoot], backupRoot: configuration.backupRoot)
            let gpgvCandidates = ["/var/jb/usr/bin/gpgv", "/usr/bin/gpgv", "/var/jb/bin/gpgv"]
            let gpgvURL = gpgvCandidates.map { URL(fileURLWithPath: $0) }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
            let signatureVerifier: any RepositorySignatureVerifying = gpgvURL.map { GPGVRepositorySignatureVerifier(executableURL: $0) } ?? UnavailableRepositorySignatureVerifier()
            let filterAuthorization = staticFilterAuthorization(for: framework.framework)
            let root = try ApplicationCompositionRoot(databaseURL: databaseURL, systemWriter: writer,
                dpkgManager: makeDPKGManager(for: environment),
                environmentDetector: environmentDetector, frameworkDetector: frameworkDetector,
                pathDetector: pathDetector, filterRewriteAuthorization: filterAuthorization,
                repositorySignatureVerifier: signatureVerifier,
                managedInjectionDirectory: configuration.injectionDirectory)
            // Build137 fast bootstrap: durable startup replay is not allowed to block the
            // inventory UI. Manual reconciliation remains available from the settings flow.
            return root
        }
        let gpgvCandidates = ["/var/jb/usr/bin/gpgv", "/usr/bin/gpgv", "/var/jb/bin/gpgv"]
        let gpgvURL = gpgvCandidates.map { URL(fileURLWithPath: $0) }.first { FileManager.default.isExecutableFile(atPath: $0.path) }
        let signatureVerifier: any RepositorySignatureVerifying = gpgvURL.map { GPGVRepositorySignatureVerifier(executableURL: $0) } ?? UnavailableRepositorySignatureVerifier()
        let root = try ApplicationCompositionRoot(databaseURL: databaseURL, dpkgManager: makeDPKGManager(for: environment),
            environmentDetector: environmentDetector, frameworkDetector: frameworkDetector,
            pathDetector: pathDetector, filterRewriteAuthorization: staticFilterAuthorization(for: framework.framework),
            repositorySignatureVerifier: signatureVerifier)
        return root
    }

    private static func staticFilterAuthorization(for framework: InjectionFrameworkKind) -> FilterRewriteAuthorization {
        switch framework {
        case .elleKit, .cydiaSubstrate:
            return .documentedStaticFilter(frameworkIdentifier: framework.rawValue)
        case .substitute, .libhooker, .unknown:
            return .unavailable
        }
    }

    private static func makeDPKGManager(for environment: DeviceEnvironmentSnapshot) -> any E6DPKGPackageManagerPort {
        guard environment.environment != .unknown, !environment.hasConflict else { return UnavailableDPKGPackageManagerAdapter() }
        let roots: [String]
        switch environment.environment {
        case .rootful:
            roots = ["/var/lib/dpkg", "/Library/dpkg"]
        case .rootless:
            guard let root = environment.jailbreakRoot else { return UnavailableDPKGPackageManagerAdapter() }
            roots = [root + "/var/lib/dpkg"]
        case .rootHide:
            roots = [RuntimeJailbreakBridge.rootHidePhysicalPath(for: "/var/lib/dpkg"),
                     RuntimeJailbreakBridge.rootHidePhysicalPath(for: "/Library/dpkg")].compactMap { $0 }
        case .unknown:
            return UnavailableDPKGPackageManagerAdapter()
        }
        for databaseRoot in roots {
            let status = URL(fileURLWithPath: databaseRoot).appendingPathComponent("status")
            guard let values = try? status.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
                  values.isRegularFile == true, values.isSymbolicLink != true else { continue }
            let suffix = ["/var/lib/dpkg", "/Library/dpkg"].first(where: { databaseRoot.hasSuffix($0) }) ?? "/var/lib/dpkg"
            let prefix = String(databaseRoot.dropLast(suffix.count))
            let executables = [prefix + "/usr/bin/dpkg", prefix + "/bin/dpkg"]
            if let executable = executables.first(where: { Persona99DPKGPackageManagerAdapter.isRootOwnedExecutable(at: $0) }) {
                return Persona99DPKGPackageManagerAdapter(databaseRoot: databaseRoot, executable: executable)
            }
        }
        return UnavailableDPKGPackageManagerAdapter()
    }
}
