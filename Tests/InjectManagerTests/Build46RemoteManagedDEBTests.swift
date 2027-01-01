import XCTest
@testable import InjectManager

final class Build46RemoteManagedDEBTests: XCTestCase {
    private struct AllowManagedAdmission: ManagedPackageEnvironmentAdmissionProviding {
        func managedPackageInstallationAdmission() async -> ManagedPackageEnvironmentAdmission { .allowed }
    }
    private struct FixedEnvironment: DeviceEnvironmentSnapshotProviding {
        let architecture: String
        init(architecture: String = "arm64") { self.architecture = architecture }
        func deviceEnvironmentSnapshot() async -> DeviceEnvironmentSnapshot {
            .init(environment: .rootless, jailbreakRoot: "/var/jb", rootSource: "fixture",
                  osVersion: "test", architecture: architecture, evidence: [])
        }
    }
    private struct ClearOwnership: DPKGPathOwnershipInspecting {
        func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport {
            .init(state: .clear, checkedPathCount: paths.count)
        }
    }
    private struct ConflictingOwnership: DPKGPathOwnershipInspecting {
        func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport {
            .init(state: .conflict, checkedPathCount: paths.count, claimedPaths: paths,
                  diagnostics: ["fixture ownership conflict"])
        }
    }

    func testAuthenticatedRepositoryDEBExtractsAndCommitsThroughE6E8() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-\(UUID().uuidString)", isDirectory: true)
        let staging = root.appendingPathComponent("StagedInputs", isDirectory: true)
        let downloads = root.appendingPathComponent("downloads", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: downloads, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let deb = try Self.writePluginDEB(to: root.appendingPathComponent("remote-plugin.deb"))
        let digest = try SHA256Digest.fileHex(at: deb)
        let repository = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Fixture Repo",
            packageIdentifier: "com.example.remoteplugin", name: "Remote Plugin", version: "2:1.4.0-3",
            architecture: "iphoneos-arm64", component: "tweaks", section: "Tweaks", maintainer: "Fixture Maintainer",
            author: "Fixture Author", description: "Fixture plugin package", filename: "f2-xz.deb",
            size: Int64(digest.byteCount), sha256: digest.digest, depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example.test/f2-xz.deb")!, trust: .authenticated)

        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: staging, jobs: jobs).accept([deb],
            suggestedTargetBundleIdentifier: nil, operation: .install,
            repositorySourceProvenance: E1RepositorySourceProvenance(repositoryPackage: repository))
        let binaryCore = DefaultBinaryIntelligenceCore()
        let analysis = try await makeE1PackageAnalysisService(binaryCore: binaryCore, jobs: jobs).analyze(intake, depth: .installationPreflight)
        let evidence = try XCTUnwrap(analysis.inputs.first?.debEvidence)
        XCTAssertEqual(evidence.integrity, .complete)
        XCTAssertEqual(evidence.businessType, .plugin)
        XCTAssertEqual(evidence.packageIdentifier, repository.packageIdentifier)
        XCTAssertEqual(evidence.version, repository.version)
        XCTAssertEqual(evidence.architecture, repository.architecture)

        let extractor = DEBArchiveValidator(binaryCore: binaryCore)
        let extracted = try await extractor.extractVerifiedPluginPayload(from: intake.stagedDirectory.appendingPathComponent(intake.manifest.files[0].relativePath),
            expectedEvidence: evidence, to: intake.stagedDirectory.appendingPathComponent(".managed-payload"))
        XCTAssertTrue(extracted.components.contains { $0.kind == .dynamicLibrary })
        XCTAssertTrue(extracted.components.contains { $0.kind == .filterPlist })

        let inventory = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"), managedPackageProjectionOnly: true)
        let e6Authority = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("e6-managed.sqlite3"))
        let sharedStore = try SQLiteSharedBusinessDataStore(databaseURL: root.appendingPathComponent("shared.sqlite3"))
        let e6Adapter = BusinessDataRepositoryPublisherAdapter(owner: .e6InstallationDeployment,
            publisher: BusinessDataDomainPublisher(owner: .e6InstallationDeployment, store: sharedStore))
        let e6SharedPublisher = E6ManagedPackageSharedDataPublisher(repository: e6Authority, adapter: e6Adapter)
        let managedRepository = E6ManagedPackageRepositoryCoordinator(authoritative: e6Authority,
            projection: inventory, sharedPublisher: e6SharedPublisher)
        let e9Reader = E9ManagedPackageIdentityReader(reader: BusinessDataDomainReader(requester: .e9Repository,
            access: SharedBusinessDataAccessService(store: sharedStore)))
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("registry.sqlite3")))
        let preparation = ManagedPackagePreparationService(generatedRegistry: registry)
        for nonFailure in [DEBConversionRouteOutcome.unsupported, .executionUnavailable, .outputRejectedByIntegrity, .timeout, .cancelled] {
            let rejected = try await preparation.prepareRepositoryPluginDEB(intake: intake,
                repositoryPackage: repository, evidence: evidence, extraction: extracted,
                injectionDirectory: destination, conversionOutcome: nonFailure)
            XCTAssertNil(rejected.preparedInstall, "\(nonFailure) must not pass complete-DEB Managed preparation")
            XCTAssertEqual(rejected.route, .rejected)
        }
        let preparedOutcome = try await preparation.prepareRepositoryPluginDEB(intake: intake,
            repositoryPackage: repository, evidence: evidence, extraction: extracted,
            injectionDirectory: destination, conversionOutcome: .definitiveFailure)
        let prepared = try XCTUnwrap(preparedOutcome.preparedInstall, preparedOutcome.diagnostics.joined(separator: "\n"))
        XCTAssertEqual(prepared.manifest.inputFormat, .convertedPluginDEBFallback)
        let identity = try XCTUnwrap(prepared.manifest.pluginIdentityDescriptors.first)
        XCTAssertEqual(identity.debianPackageIdentifier, repository.packageIdentifier)
        XCTAssertEqual(identity.source.kind, .repositoryDownload)
        XCTAssertEqual(identity.source.repositoryTrust, .authenticated)
        XCTAssertEqual(identity.source.debianVersion, repository.version)
        XCTAssertEqual(identity.versionEvidence.first { $0.origin == .repositoryPackagesIndex }?.value, repository.version)
        XCTAssertEqual(prepared.plan.pluginIdentityDescriptors, [identity])

        let writer = TransactionalFileSystemE6Adapter(allowedDestinationRoots: [destination],
            allowedArtifactRoots: [intake.stagedDirectory], backupRoot: root.appendingPathComponent("backups", isDirectory: true))
        let blockedInstaller = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: writer),
            registrar: managedRepository, environmentAdmission: AllowManagedAdmission(),
            environmentSnapshotProvider: FixedEnvironment(), dpkgPathOwnershipInspector: ConflictingOwnership())
        do {
            _ = try await blockedInstaller.install(manifest: prepared.manifest, record: prepared.record, plan: prepared.plan)
            XCTFail("E6 must repeat DPKG path ownership validation immediately before writes")
        } catch let error as E6ManagedPackageInstallError {
            guard case .environmentBlocked = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: destination.appendingPathComponent("RemoteDemo.dylib").path))
        let wrongArchitectureInstaller = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: writer),
            registrar: managedRepository, environmentAdmission: AllowManagedAdmission(),
            environmentSnapshotProvider: FixedEnvironment(architecture: "x86_64"), dpkgPathOwnershipInspector: ClearOwnership())
        do {
            _ = try await wrongArchitectureInstaller.install(manifest: prepared.manifest, record: prepared.record, plan: prepared.plan)
            XCTFail("E6 must reject a Dylib architecture that does not match E7")
        } catch let error as E6ManagedPackageInstallError {
            guard case .environmentBlocked = error else { return XCTFail("Unexpected error: \(error)") }
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: destination.appendingPathComponent("RemoteDemo.dylib").path))
        let installer = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: writer),
            registrar: managedRepository, environmentAdmission: AllowManagedAdmission(),
            environmentSnapshotProvider: FixedEnvironment(), dpkgPathOwnershipInspector: ClearOwnership(),
            journal: PropertyListE6LifecycleJournalStore(root: root.appendingPathComponent("journal", isDirectory: true)))
        let receipt = try await installer.install(manifest: prepared.manifest, record: prepared.record, plan: prepared.plan)
        XCTAssertTrue(receipt.isDeploymentVerified)
        XCTAssertEqual(receipt.identitySnapshotSHA256, ManagedPluginIdentityDigest.sha256([identity]))

        let persistedPackages = try await inventory.managedPackages()
        let persisted = try XCTUnwrap(persistedPackages.first)
        XCTAssertEqual(persisted.managedPackageIdentifier, prepared.manifest.managedPackageIdentifier)
        XCTAssertTrue(persisted.pluginIdentityDescriptors.isEmpty, "E8 must not retain E6 identity evidence")
        let persistedPlugins = try await inventory.plugins()
        let plugin = try XCTUnwrap(persistedPlugins.first { $0.identifier == identity.pluginIdentifier })
        XCTAssertEqual(plugin.ownership, .injectManager)
        XCTAssertEqual(plugin.packageIdentifier, repository.packageIdentifier)
        XCTAssertEqual(plugin.version, repository.version)
        let e9ManagedPackages = try await e9Reader.readManagedPackages(for: persistedPlugins)
        XCTAssertEqual(e9ManagedPackages.first?.pluginIdentityDescriptors.first?.source.kind, .repositoryDownload)
        XCTAssertEqual(e9ManagedPackages.first?.pluginIdentityDescriptors.first?.debianPackageIdentifier, repository.packageIdentifier)
        let association = try await RepositoryLocalPackageStateService().association(for: repository,
            dpkgPackages: [], localPlugins: persistedPlugins, inventoryIsComplete: true, managedPackageReader: e9Reader)
        XCTAssertEqual(association.status.title, "Managed 已安装")
        XCTAssertTrue(association.status.detail.contains(repository.version))
    }

    func testRemoteControlIdentityMismatchCannotBecomeManaged() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Mismatch-\(UUID().uuidString)", isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let deb = try Self.writePluginDEB(to: root.appendingPathComponent("remote-plugin.deb"))
        let digest = try SHA256Digest.fileHex(at: deb)
        let wrong = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Fixture Repo",
            packageIdentifier: "com.filterkit.not-the-same", name: "Wrong", version: "1.0.0",
            architecture: "iphoneos-arm", component: "tweaks", section: "Tweaks", maintainer: nil,
            author: nil, description: nil, filename: "wrong.deb", size: Int64(digest.byteCount),
            sha256: digest.digest, depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example.test/wrong.deb")!, trust: .authenticated)
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: staging, jobs: jobs).accept([deb],
            suggestedTargetBundleIdentifier: nil, operation: .install,
            repositorySourceProvenance: E1RepositorySourceProvenance(repositoryPackage: wrong))
        let binaryCore = DefaultBinaryIntelligenceCore()
        let analysis = try await makeE1PackageAnalysisService(binaryCore: binaryCore).analyze(intake)
        let evidence = try XCTUnwrap(analysis.inputs.first?.debEvidence)
        let extraction = try await DEBArchiveValidator(binaryCore: binaryCore).extractVerifiedPluginPayload(
            from: intake.stagedDirectory.appendingPathComponent(intake.manifest.files[0].relativePath),
            expectedEvidence: evidence, to: intake.stagedDirectory.appendingPathComponent(".payload"))
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("registry.sqlite3")))
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: registry).prepareRepositoryPluginDEB(
            intake: intake, repositoryPackage: wrong, evidence: evidence, extraction: extraction,
            injectionDirectory: root.appendingPathComponent("DynamicLibraries"), conversionOutcome: .definitiveFailure)
        XCTAssertNil(outcome.preparedInstall)
        XCTAssertEqual(outcome.route, .rejected)
    }

    func testPayloadOnlyIncompleteRemoteDEBUsesAuthenticatedIndexIdentity() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Incomplete-\(UUID().uuidString)", isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let deb = try Self.writePluginDEB(to: root.appendingPathComponent("payload-only.deb"), includeControl: false)
        let digest = try SHA256Digest.fileHex(at: deb)
        let repository = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Fixture Repo",
            packageIdentifier: "com.example.remoteplugin", name: "Remote Plugin", version: "2:1.4.0-3",
            architecture: "iphoneos-arm64", component: "tweaks", section: "Tweaks", maintainer: nil,
            author: nil, description: "Payload-only fixture", filename: "payload-only.deb",
            size: Int64(digest.byteCount), sha256: digest.digest, depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example.test/payload-only.deb")!, trust: .authenticated)
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: staging, jobs: jobs).accept([deb],
            suggestedTargetBundleIdentifier: nil, operation: .install,
            repositorySourceProvenance: E1RepositorySourceProvenance(repositoryPackage: repository))
        let core = DefaultBinaryIntelligenceCore()
        let analysis = try await makeE1PackageAnalysisService(binaryCore: core).analyze(intake)
        let evidence = try XCTUnwrap(analysis.inputs.first?.debEvidence)
        XCTAssertEqual(evidence.integrity, .incompleteUsable)
        XCTAssertNil(evidence.packageIdentifier)
        XCTAssertTrue(intake.manifest.repositorySourceProvenance?.matchesManagedFallback(evidence) == true)
        let extraction = try await DEBArchiveValidator(binaryCore: core).extractVerifiedPluginPayload(
            from: intake.stagedDirectory.appendingPathComponent(intake.manifest.files[0].relativePath),
            expectedEvidence: evidence, to: intake.stagedDirectory.appendingPathComponent(".payload"))
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("registry.sqlite3")))
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: registry).prepareRepositoryPluginDEB(
            intake: intake, repositoryPackage: repository, evidence: evidence, extraction: extraction,
            injectionDirectory: root.appendingPathComponent("DynamicLibraries"), conversionOutcome: .notAttempted)
        let prepared = try XCTUnwrap(outcome.preparedInstall, outcome.diagnostics.joined(separator: "\n"))
        XCTAssertEqual(prepared.manifest.inputFormat, .incompletePluginDEB)
        let identity = try XCTUnwrap(prepared.manifest.pluginIdentityDescriptors.first)
        XCTAssertEqual(identity.source.debianPackageIdentifier, repository.packageIdentifier)
        XCTAssertEqual(identity.versionEvidence.filter { $0.kind == .debianPackageVersion }.map(\.origin), [.repositoryPackagesIndex])
        let relationshipRecord = RepositoryPackageRecord(repositoryID: repository.repositoryID,
            repositoryName: repository.repositoryName, packageIdentifier: repository.packageIdentifier,
            name: repository.name, version: repository.version, architecture: repository.architecture,
            component: repository.component, section: repository.section, maintainer: repository.maintainer,
            author: repository.author, description: repository.description, filename: repository.filename,
            size: repository.size, sha256: repository.sha256, depends: "Pre-Depends: firmware (>= 15.0)",
            homepage: repository.homepage, sourceURL: repository.sourceURL, trust: .authenticated)
        let blocked = try await ManagedPackagePreparationService(generatedRegistry: registry).prepareRepositoryPluginDEB(
            intake: intake, repositoryPackage: relationshipRecord, evidence: evidence, extraction: extraction,
            injectionDirectory: root.appendingPathComponent("DynamicLibraries"), conversionOutcome: .notAttempted)
        XCTAssertNil(blocked.preparedInstall)
    }

    func testUnresolvedDebianRelationshipsBlockManagedTakeover() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Depends-\(UUID().uuidString)", isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let deb = try Self.writePluginDEB(to: root.appendingPathComponent("depends.deb"), depends: "mobilesubstrate (>= 0.9)")
        let digest = try SHA256Digest.fileHex(at: deb)
        let repository = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Fixture Repo",
            packageIdentifier: "com.example.remoteplugin", name: "Remote Plugin", version: "2:1.4.0-3",
            architecture: "iphoneos-arm64", component: "tweaks", section: "Tweaks", maintainer: nil,
            author: nil, description: nil, filename: "depends.deb", size: Int64(digest.byteCount),
            sha256: digest.digest, depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example.test/depends.deb")!, trust: .authenticated)
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: staging, jobs: jobs).accept([deb],
            suggestedTargetBundleIdentifier: nil, operation: .install,
            repositorySourceProvenance: E1RepositorySourceProvenance(repositoryPackage: repository))
        let core = DefaultBinaryIntelligenceCore()
        let analysis = try await makeE1PackageAnalysisService(binaryCore: core).analyze(intake)
        let evidence = try XCTUnwrap(analysis.inputs.first?.debEvidence)
        XCTAssertTrue(evidence.semanticFindings.contains { $0.hasPrefix("control-relationship:depends:") })
        let extraction = try await DEBArchiveValidator(binaryCore: core).extractVerifiedPluginPayload(
            from: intake.stagedDirectory.appendingPathComponent(intake.manifest.files[0].relativePath),
            expectedEvidence: evidence, to: intake.stagedDirectory.appendingPathComponent(".payload"))
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("registry.sqlite3")))
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: registry).prepareRepositoryPluginDEB(
            intake: intake, repositoryPackage: repository, evidence: evidence, extraction: extraction,
            injectionDirectory: root.appendingPathComponent("DynamicLibraries"), conversionOutcome: .definitiveFailure)
        XCTAssertNil(outcome.preparedInstall)
        XCTAssertEqual(outcome.route, .rejected)
    }

    func testMaintainerScriptsAreNeverSilentlyDroppedForManagedFallback() async throws {
        let deb = TestFixtures.url("FilterKit-DEB/f2-xz.deb")
        let evidence = await DEBIntegrityInspectionService().inspect(deb)
        XCTAssertTrue(evidence.semanticFindings.contains { $0.hasPrefix("maintainer-script:") })
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Scripts-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        do {
            _ = try await DEBArchiveValidator().extractVerifiedPluginPayload(from: deb, expectedEvidence: evidence,
                to: root.appendingPathComponent("payload"))
            XCTFail("Maintainer scripts must block Managed takeover")
        } catch let error as DEBPayloadExtractionError {
            XCTAssertEqual(error, .maintainerScriptsUnsupported)
        }
    }

    func testRootlessDPKGOwnershipMapsLogicalPackagePathsToJailbreakRoot() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Rootless-\(UUID().uuidString)", isDirectory: true)
        let jailbreakRoot = root.appendingPathComponent("var/jb", isDirectory: true)
        let dpkg = jailbreakRoot.appendingPathComponent("var/lib/dpkg", isDirectory: true)
        let info = dpkg.appendingPathComponent("info", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try "Package: fixture-rootless-owner\nStatus: install ok installed\nArchitecture: iphoneos-arm64\n\n".write(to: dpkg.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        let logical = "/Library/MobileSubstrate/DynamicLibraries/Owned.dylib"
        try logical.write(to: info.appendingPathComponent("fixture-rootless-owner.list"), atomically: true, encoding: .utf8)
        let physical = jailbreakRoot.appendingPathComponent(String(logical.dropFirst())).path
        let environment = DeviceEnvironmentSnapshot(environment: .rootless, jailbreakRoot: jailbreakRoot.path,
            rootSource: "fixture", osVersion: "test", architecture: "arm64", evidence: [])
        let report = await DPKGFileOwnershipInspector().inspect(paths: [physical], environment: environment)
        XCTAssertEqual(report.state, .conflict)
    }

    func testExtractionRejectsChangedSourceBytes() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-Changed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = TestFixtures.url("FilterKit-DEB/f2-xz.deb")
        let copy = root.appendingPathComponent("package.deb")
        try FileManager.default.copyItem(at: source, to: copy)
        let evidence = await DEBIntegrityInspectionService().inspect(copy)
        var changed = try Data(contentsOf: copy); changed.append(0x00); try changed.write(to: copy)
        do {
            _ = try await DEBArchiveValidator().extractVerifiedPluginPayload(from: copy, expectedEvidence: evidence,
                to: root.appendingPathComponent("payload"))
            XCTFail("Changed DEB must not be extracted")
        } catch let error as DEBPayloadExtractionError {
            XCTAssertEqual(error, .sourceChanged)
        }
    }

    func testDPKGOwnershipInspectorIsFailClosedAndDetectsClaims() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build46-DPKG-\(UUID().uuidString)", isDirectory: true)
        let dpkg = root.appendingPathComponent("var/lib/dpkg", isDirectory: true)
        let info = dpkg.appendingPathComponent("info", isDirectory: true)
        try FileManager.default.createDirectory(at: info, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        try "Package: fixture-owner\nStatus: hold ok installed\nArchitecture: iphoneos-arm\n\n".write(to: dpkg.appendingPathComponent("status"), atomically: true, encoding: .utf8)
        let logicalOwned = "/Library/MobileSubstrate/DynamicLibraries/Owned.dylib"
        let owned = root.appendingPathComponent(String(logicalOwned.dropFirst())).path
        try logicalOwned.write(to: info.appendingPathComponent("fixture-owner.list"), atomically: true, encoding: .utf8)
        let environment = DeviceEnvironmentSnapshot(environment: .rootful, jailbreakRoot: root.path,
            rootSource: "fixture", osVersion: "test", architecture: "arm64", evidence: [])
        let inspector = DPKGFileOwnershipInspector()
        let conflict = await inspector.inspect(paths: [owned], environment: environment)
        XCTAssertEqual(conflict.state, .conflict)
        let freeLogical = "/Library/MobileSubstrate/DynamicLibraries/Free.dylib"
        let freePhysical = root.appendingPathComponent(String(freeLogical.dropFirst())).path
        let clear = await inspector.inspect(paths: [freePhysical], environment: environment)
        XCTAssertEqual(clear.state, .clear)
        try "\(freeLogical)\n\(freeLogical).distrib\nfixture-owner\n".write(to: dpkg.appendingPathComponent("diversions"), atomically: true, encoding: .utf8)
        let diverted = await inspector.inspect(paths: [freePhysical], environment: environment)
        XCTAssertEqual(diverted.state, .conflict)
        try FileManager.default.removeItem(at: dpkg.appendingPathComponent("diversions"))
        try FileManager.default.removeItem(at: info.appendingPathComponent("fixture-owner.list"))
        let unknown = await inspector.inspect(paths: [owned], environment: environment)
        XCTAssertEqual(unknown.state, .indeterminate)
    }

    private static func writePluginDEB(to url: URL, includeControl: Bool = true, depends: String? = nil) throws -> URL {
        var controlText = "Package: com.example.remoteplugin\nVersion: 2:1.4.0-3\nArchitecture: iphoneos-arm64\nMaintainer: Fixture Maintainer <fixture@example.test>\nDescription: Remote Managed plugin fixture\nSection: Tweaks\n"
        if let depends { controlText += "Depends: \(depends)\n" }
        let control = Data(controlText.utf8)
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.remote.target"]]], format: .xml, options: 0)
        let dylib = (try? Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))) ?? Data()
        let controlTar = tarArchive([("control", control)])
        let dataTar = tarArchive([
            ("var/jb/Library/MobileSubstrate/DynamicLibraries/RemoteDemo.dylib", dylib),
            ("var/jb/Library/MobileSubstrate/DynamicLibraries/RemoteDemo.plist", plist)
        ])
        var deb = Data("!<arch>\n".utf8)
        appendARMember(name: "debian-binary", data: Data("2.0\n".utf8), to: &deb)
        if includeControl { appendARMember(name: "control.tar", data: controlTar, to: &deb) }
        appendARMember(name: "data.tar", data: dataTar, to: &deb)
        try deb.write(to: url, options: .atomic)
        return url
    }

    private static func tarArchive(_ files: [(String, Data)]) -> Data {
        var archive = Data()
        for (path, content) in files {
            var header = Data(repeating: 0, count: 512)
            put(path, into: &header, range: 0..<100)
            put(octal(0o100644, width: 8), into: &header, range: 100..<108)
            put(octal(0, width: 8), into: &header, range: 108..<116)
            put(octal(0, width: 8), into: &header, range: 116..<124)
            put(octal(UInt64(content.count), width: 12), into: &header, range: 124..<136)
            put(octal(0, width: 12), into: &header, range: 136..<148)
            for index in 148..<156 { header[index] = 0x20 }
            header[156] = 0x30
            put("ustar\0", into: &header, range: 257..<263)
            put("00", into: &header, range: 263..<265)
            let checksum = header.reduce(UInt64(0)) { $0 + UInt64($1) }
            put(String(format: "%06o", checksum) + "\0 ", into: &header, range: 148..<156)
            archive.append(header)
            archive.append(content)
            let padding = (512 - (content.count % 512)) % 512
            if padding > 0 { archive.append(Data(repeating: 0, count: padding)) }
        }
        archive.append(Data(repeating: 0, count: 1024))
        return archive
    }

    private static func appendARMember(name: String, data: Data, to archive: inout Data) {
        var header = Data(repeating: 0x20, count: 60)
        put(name + "/", into: &header, range: 0..<16)
        put("0", into: &header, range: 16..<28)
        put("0", into: &header, range: 28..<34)
        put("0", into: &header, range: 34..<40)
        put("100644", into: &header, range: 40..<48)
        put(String(data.count), into: &header, range: 48..<58)
        header[58] = 0x60; header[59] = 0x0a
        archive.append(header); archive.append(data)
        if data.count % 2 == 1 { archive.append(0x0a) }
    }

    private static func put(_ value: String, into data: inout Data, range: Range<Int>) {
        let bytes = Array(value.utf8)
        guard bytes.count <= range.count else { return }
        for (offset, byte) in bytes.enumerated() { data[range.lowerBound + offset] = byte }
    }

    private static func octal(_ value: UInt64, width: Int) -> String {
        let digits = String(value, radix: 8)
        return String(repeating: "0", count: max(0, width - digits.count - 1)) + digits + "\0"
    }

}
