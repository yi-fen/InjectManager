import XCTest
@testable import InjectManager

final class Build24ManagedPackageWorkflowTests: XCTestCase {
    func testGreenPathReusesNativePlistWithoutBinaryDeepAnalysis() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let componentsRoot = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: componentsRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        // A valid-looking Mach-O magic is sufficient for Green preflight; no Mach-O parser is invoked.
        let dylibData = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plistData = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        try dylibData.write(to: componentsRoot.appendingPathComponent("Demo.dylib"))
        try plistData.write(to: componentsRoot.appendingPathComponent("Demo.plist"))

        let job = InstallJob(operation: .importPackage)
        let stagedFile = E1StagedInputFile(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip,
            byteCount: 10, sha256: String(repeating: "a", count: 64))
        let inputManifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target", files: [stagedFile])
        let intake = E1InputIntakeResult(job: job, manifest: inputManifest, stagedDirectory: staging)
        let dylibHash = SHA256Digest.hex(dylibData)
        let dylibIdentity = try await build24IdentityEvidence(dylibData)
        let plistHash = SHA256Digest.hex(plistData)
        let components = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(dylibData.count), sha256: dylibHash, binaryEvidence: dylibIdentity),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64(plistData.count), sha256: plistHash)
        ]
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: inputManifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: components, diagnostics: [])],
            businessType: .plugin, components: components, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))
        let service = ManagedPackagePreparationService(generatedRegistry: registry)
        let outcome = try await service.prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        XCTAssertEqual(outcome.route, .greenPath, outcome.diagnostics.joined(separator: " | "))
        XCTAssertEqual(outcome.preparedInstall?.manifest.components.count, 2)
        XCTAssertEqual(outcome.preparedInstall?.plan.operations.count, 2)
        XCTAssertEqual(outcome.preparedInstall?.manifest.associatedBundleIdentifiers, ["com.example.target"])
        XCTAssertEqual(outcome.preparedInstall?.plistProvenance, .native)
        XCTAssertEqual(outcome.preparedInstall?.plistProvenance, .native)
        let identity = try XCTUnwrap(outcome.preparedInstall?.manifest.pluginIdentityDescriptors.first)
        XCTAssertEqual(identity.source.kind, .localImport)
        XCTAssertEqual(identity.source.originalFileName, "Demo.zip")
        XCTAssertNil(identity.debianPackageIdentifier)
        XCTAssertEqual(identity.plists.first?.provenance, .native)
        XCTAssertEqual(identity.plists.first?.targetBundleIdentifiers, ["com.example.target"])
        XCTAssertEqual(outcome.preparedInstall?.plan.pluginIdentityDescriptors, [identity])
        XCTAssertEqual(outcome.preparedInstall?.record.pluginIdentityDescriptors, [identity])
        XCTAssertTrue(outcome.diagnostics.contains { $0.contains("未执行 Mach-O/Objective-C 深度分析") })
    }

    func testGreenPathReusesMarkedGeneratedPlistWithoutRegistryAdmissionGate() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let payload = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]], "Generated": true], format: .xml, options: 0)
        let dylibIdentity = try await build24IdentityEvidence(dylib)
        let dylibURL = payload.appendingPathComponent("Demo.dylib")
        let plistURL = payload.appendingPathComponent("Demo.plist")
        try dylib.write(to: dylibURL); try plist.write(to: plistURL)
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))
        _ = try await registry.registerExistingGeneratedPlist(stagingRoot: payload, componentURL: dylibURL, plistURL: plistURL,
            componentRelativePath: "Demo.dylib", plistRelativePath: "Demo.plist", targetBundleIdentifier: "com.example.target",
            generatorVersion: "F5-test", analysisEvidenceIdentifier: "evidence-123")
        let job = InstallJob(operation: .importPackage)
        let manifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip, byteCount: 1, sha256: String(repeating: "b", count: 64))])
        let intake = E1InputIntakeResult(job: job, manifest: manifest, stagedDirectory: staging)
        let facts = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib), binaryEvidence: dylibIdentity),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64((try Data(contentsOf: plistURL)).count), sha256: try SHA256Digest.fileHex(at: plistURL).digest)
        ]
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: facts, diagnostics: [])],
            businessType: .plugin, components: facts, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: registry)
            .prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        XCTAssertEqual(outcome.route, .greenPath, outcome.diagnostics.joined(separator: " | "))
        XCTAssertEqual(outcome.preparedInstall?.plistProvenance, .injectManagerGenerated)
        let markedRoot = try XCTUnwrap(try PropertyListSerialization.propertyList(from: Data(contentsOf: plistURL), options: [], format: nil) as? [String: Any])
        XCTAssertEqual(markedRoot["InjectManagerGenerated"] as? Bool, true)
        XCTAssertEqual(markedRoot["InjectManagerGeneratorVersion"] as? String, "F5-test")
        XCTAssertTrue(outcome.diagnostics.contains { $0.contains("不重新生成") })
    }

    func testStaleRegistryDoesNotBlockMarkedPlistGreenPathReuse() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let payload = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        let dylibURL = payload.appendingPathComponent("Demo.dylib"); let plistURL = payload.appendingPathComponent("Demo.plist")
        try dylib.write(to: dylibURL); try plist.write(to: plistURL)
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))
        _ = try await registry.registerExistingGeneratedPlist(stagingRoot: payload, componentURL: dylibURL, plistURL: plistURL,
            componentRelativePath: "Demo.dylib", plistRelativePath: "Demo.plist", targetBundleIdentifier: "com.example.target",
            generatorVersion: "F5-test", analysisEvidenceIdentifier: "evidence-123")
        let updatedDylib = try Data(contentsOf: TestFixtures.url("real-txsp.dylib"))
        try updatedDylib.write(to: dylibURL)
        let updatedDylibIdentity = try await build24IdentityEvidence(updatedDylib)
        let job = InstallJob(operation: .importPackage)
        let manifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip, byteCount: 1, sha256: String(repeating: "c", count: 64))])
        let intake = E1InputIntakeResult(job: job, manifest: manifest, stagedDirectory: staging)
        let facts = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(updatedDylib.count), sha256: SHA256Digest.hex(updatedDylib), binaryEvidence: updatedDylibIdentity),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64((try Data(contentsOf: plistURL)).count), sha256: try SHA256Digest.fileHex(at: plistURL).digest)
        ]
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: facts, diagnostics: [])],
            businessType: .plugin, components: facts, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: registry)
            .prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        XCTAssertEqual(outcome.route, .greenPath, outcome.diagnostics.joined(separator: " | "))
        XCTAssertNotNil(outcome.preparedInstall)
        XCTAssertEqual(outcome.preparedInstall?.plistProvenance, .injectManagerGenerated)
        XCTAssertTrue(outcome.diagnostics.joined().contains("不重新生成"))
    }

    func testAuthenticatedRepositoryDEBProvenanceIsCapturedAndMatchedToControlIdentity() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fixture = TestFixtures.url("Build38-DEB/real-plugin-with-macho.deb")
        let digest = try SHA256Digest.fileHex(at: fixture)
        let package = RepositoryPackageRecord(repositoryID: UUID(), repositoryName: "Example Repo",
            packageIdentifier: "com.example.fixturetweak", name: "Fixture Tweak", version: "1.0",
            architecture: "iphoneos-arm64", component: "tweaks", section: "Tweaks", maintainer: nil, author: nil,
            description: nil, filename: "pool/fixture-tweak.deb", size: Int64(digest.byteCount), sha256: digest.digest,
            depends: nil, homepage: nil, sourceURL: URL(string: "https://repo.example/pool/fixture-tweak.deb")!, trust: .authenticated)
        let source = E1RepositorySourceProvenance(repositoryPackage: package)
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"), jobs: jobs)
            .accept([fixture], suggestedTargetBundleIdentifier: nil, operation: .install,
                repositorySourceProvenance: source)
        XCTAssertEqual(intake.manifest.schemaVersion, 3)
        XCTAssertEqual(intake.manifest.repositorySourceProvenance, source)
        let analysis = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: jobs)
            .analyze(intake, depth: .installationPreflight)
        let debEvidence = try XCTUnwrap(analysis.inputs.first?.debEvidence)
        XCTAssertEqual(debEvidence.businessType, .plugin)
        XCTAssertTrue(source.matches(debEvidence), "Authenticated APT identity must match the downloaded DEB Control fields and bytes.")
        let mismatched = RepositoryPackageRecord(repositoryID: package.repositoryID, repositoryName: package.repositoryName,
            packageIdentifier: package.packageIdentifier, name: package.name, version: "2.0", architecture: package.architecture,
            component: package.component, section: package.section, maintainer: package.maintainer, author: package.author,
            description: package.description, filename: package.filename, size: package.size, sha256: package.sha256,
            depends: package.depends, homepage: package.homepage, sourceURL: package.sourceURL, trust: .authenticated)
        XCTAssertFalse(E1RepositorySourceProvenance(repositoryPackage: mismatched).matches(debEvidence))
    }

    func testGreenPathPreservesMachOVersionEvidenceWithoutTreatingItAsProductVersion() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let payload = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        try dylib.write(to: payload.appendingPathComponent("Demo.dylib")); try plist.write(to: payload.appendingPathComponent("Demo.plist"))
        let report = try await build24IdentityEvidence(dylib)
        let components = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib), binaryEvidence: report),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64(plist.count), sha256: SHA256Digest.hex(plist))
        ]
        let job = InstallJob(operation: .importPackage)
        let inputManifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip, byteCount: 1, sha256: String(repeating: "a", count: 64))])
        let intake = E1InputIntakeResult(job: job, manifest: inputManifest, stagedDirectory: staging)
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: inputManifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: components)],
            businessType: .plugin, components: components, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))
        let preparationOutcome = try await ManagedPackagePreparationService(generatedRegistry: registry)
            .prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        let prepared = try XCTUnwrap(preparationOutcome.preparedInstall)
        let identity = try XCTUnwrap(prepared.manifest.pluginIdentityDescriptors.first)
        XCTAssertNil(identity.productVersion, "Mach-O metadata is not a product release version")
        XCTAssertEqual(identity.dylibs.first?.machOUUID, report.slices.first?.uuid)
        XCTAssertEqual(identity.dylibs.first?.currentVersionRaw, report.slices.first?.dylibCurrentVersion)
        XCTAssertNotNil(identity.dylibs.first?.sourceVersionRaw)
        XCTAssertNotNil(identity.versionEvidence.first(where: { $0.kind == .machOCurrentVersion }))
        XCTAssertNotNil(identity.versionEvidence.first(where: { $0.kind == .machOSourceVersion }))
    }

    func testPersona99ConfigurationRequiresOneUnambiguousVerifiedDirectory() throws {
        let one = InjectionPathSnapshot(records: [
            .init(framework: .elleKit, role: .primaryInjectionDirectory, path: "/var/jb/usr/lib/TweakInject", exists: true, confidence: .verified, source: "test"),
            .init(framework: .elleKit, role: .filterPlistDirectory, path: "/var/jb/usr/lib/TweakInject", exists: true, confidence: .supporting, source: "test")
        ])
        let config = try Persona99ExecutionConfiguration(paths: one, artifactRoot: URL(fileURLWithPath: "/var/mobile/stage"), backupRoot: URL(fileURLWithPath: "/var/mobile/backups"))
        XCTAssertEqual(config.injectionDirectory.path, "/var/jb/usr/lib/TweakInject")
        let ambiguous = InjectionPathSnapshot(records: one.records + [
            .init(framework: .elleKit, role: .primaryInjectionDirectory, path: "/var/jb/Library/TweakInject", exists: true, confidence: .strong, source: "test"),
            .init(framework: .elleKit, role: .filterPlistDirectory, path: "/var/jb/Library/TweakInject", exists: true, confidence: .supporting, source: "test")
        ])
        XCTAssertThrowsError(try Persona99ExecutionConfiguration(paths: ambiguous, artifactRoot: URL(fileURLWithPath: "/var/mobile/stage"), backupRoot: URL(fileURLWithPath: "/var/mobile/backups")))
    }
}

private struct Build24AllowManagedAdmission: ManagedPackageEnvironmentAdmissionProviding {
    func managedPackageInstallationAdmission() async -> ManagedPackageEnvironmentAdmission { .allowed }
}

extension Build24ManagedPackageWorkflowTests {
    func testGreenPathWorkflowExecutesE6ThenCreatesE8ManagedOwnership() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let payload = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        let backup = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        let dylibIdentity = try await build24IdentityEvidence(dylib)
        try dylib.write(to: payload.appendingPathComponent("Demo.dylib"))
        try plist.write(to: payload.appendingPathComponent("Demo.plist"))

        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        var job = try await jobs.create(operation: .install)
        job = try await jobs.apply(.inputIdentified, to: job.id)
        job = try await jobs.apply(.packageClassified, to: job.id)
        let inputManifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip, byteCount: 1, sha256: String(repeating: "e", count: 64))])
        let intake = E1InputIntakeResult(job: job, manifest: inputManifest, stagedDirectory: staging)
        let components = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib), binaryEvidence: dylibIdentity),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64(plist.count), sha256: SHA256Digest.hex(plist))
        ]
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: inputManifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: components)],
            businessType: .plugin, components: components, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let inventory = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"), managedPackageProjectionOnly: true)
        let e6Authority = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("e6-managed.sqlite3"))
        let managedRepository = E6ManagedPackageRepositoryCoordinator(authoritative: e6Authority, projection: inventory)
        let writer = TransactionalFileSystemE6Adapter(allowedDestinationRoots: [destination], allowedArtifactRoots: [staging], backupRoot: backup)
        let deployment = E6PackageDeploymentService(writer: writer)
        let journal = PropertyListE6LifecycleJournalStore(root: root.appendingPathComponent("journal", isDirectory: true))
        let installer = E6ManagedPackageInstaller(deployment: deployment, registrar: managedRepository,
            environmentAdmission: Build24AllowManagedAdmission(),
            environmentSnapshotProvider: Build24FixedEnvironment(), dpkgPathOwnershipInspector: Build24ClearOwnership(), journal: journal)
        let registry = GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))
        let workflow = ManagedPackageInstallWorkflow(preparation: ManagedPackagePreparationService(generatedRegistry: registry),
            installer: installer, jobs: jobs)

        let outcome = try await workflow.prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        XCTAssertEqual(outcome.route, .greenPath, outcome.diagnostics.joined(separator: " | "))
        let prepared = try XCTUnwrap(outcome.preparedInstall)
        do {
            _ = try await workflow.install(prepared, jobID: job.id, userConfirmed: false)
            XCTFail("Managed Package execution must require explicit user confirmation")
        } catch let error as ManagedPackagePreparationError {
            XCTAssertEqual(error, .userConfirmationRequired)
        }
        XCTAssertFalse(FileManager.default.fileExists(atPath: destination.appendingPathComponent("Demo.dylib").path))
        let receipt = try await workflow.install(prepared, jobID: job.id, userConfirmed: true)
        XCTAssertTrue(receipt.isDeploymentVerified)
        XCTAssertTrue(FileManager.default.fileExists(atPath: destination.appendingPathComponent("Demo.dylib").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: destination.appendingPathComponent("Demo.plist").path))
        let managedPackages = try await inventory.managedPackages()
        XCTAssertEqual(managedPackages.count, 1)
        let plugins = try await inventory.plugins()
        XCTAssertEqual(plugins.count, 1)
        XCTAssertEqual(plugins[0].ownership, .injectManager)
        XCTAssertEqual(plugins[0].packageKind, .managedPackage)
        XCTAssertEqual(plugins[0].managedPackageIdentifier, prepared.manifest.managedPackageIdentifier)
        let loadedJob = try await jobs.find(job.id)
        let finalJob = try XCTUnwrap(loadedJob)
        XCTAssertEqual(finalJob.state, .completed)
    }
}

extension Build24ManagedPackageWorkflowTests {
    func testE1GreenPreflightCollectsLightweightMachOIdentityWithoutObjectiveCDeepAnalysis() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        let intakeService = E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"), jobs: jobs)
        let fixture = TestFixtures.url("native-pair.zip")
        let intake = try await intakeService.accept([fixture], suggestedTargetBundleIdentifier: "com.example.target")
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: jobs)
            .analyze(intake, depth: .installationPreflight)
        XCTAssertEqual(result.businessType, .plugin)
        XCTAssertFalse(result.components.filter { $0.kind == .dynamicLibrary }.isEmpty)
        let dylibEvidence = result.components.filter { $0.kind == .dynamicLibrary }
        XCTAssertFalse(dylibEvidence.isEmpty)
        XCTAssertTrue(dylibEvidence.allSatisfy { $0.binaryEvidence != nil })
        XCTAssertTrue(dylibEvidence.allSatisfy { $0.binaryEvidence?.availableCapabilities.contains(.loadCommands) == true })
        XCTAssertTrue(dylibEvidence.allSatisfy { $0.binaryEvidence?.availableCapabilities.contains(.objectiveCMetadata) == false })
        XCTAssertTrue(dylibEvidence.allSatisfy { $0.diagnostics.contains { $0.contains("不解析 Objective-C") } })
        let injection = root.appendingPathComponent("injection", isDirectory: true)
        try FileManager.default.createDirectory(at: injection, withIntermediateDirectories: true)
        let outcome = try await ManagedPackagePreparationService(generatedRegistry: GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))).prepare(intake: intake, analysis: result,
                injectionDirectory: injection)
        XCTAssertEqual(outcome.route, .greenPath, outcome.diagnostics.joined(separator: " | "))
        XCTAssertEqual(outcome.preparedInstall?.plan.operations.count, 2)
    }
}

private struct Build24EmptyApplicationScanner: ApplicationInventoryScanning {
    func scan() async throws -> ApplicationInventoryScan {
        .init(applications: [], metadata: .init(source: "build24-test-empty-apps", isAuthoritative: true, isComplete: true))
    }
}

private struct Build24DuplicateLoosePluginScanner: PluginInventoryScanning {
    let dylibPath: String
    let plistPath: String
    func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        let plugin = InventoryPlugin(identifier: "component:" + dylibPath, displayName: "Demo",
            ownership: .unknown, packageKind: .unknown,
            components: [.init(name: "Demo.dylib", kind: "Dylib", path: dylibPath),
                         .init(name: "Demo.plist", kind: "FilterPlist", path: plistPath)],
            associatedBundleIdentifiers: ["com.example.target"], isVerified: false)
        return .init(plugins: [plugin], metadata: .init(source: "build24-test-loose-scan", isAuthoritative: true, isComplete: true))
    }
}

extension Build24ManagedPackageWorkflowTests {
    func testUnifiedInventoryScanMergesLoosePathDiscoveryIntoManagedIdentity() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let payload = staging.appendingPathComponent("payload", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        let backup = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: payload, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        let plist = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        let dylibIdentity = try await build24IdentityEvidence(dylib)
        try dylib.write(to: payload.appendingPathComponent("Demo.dylib")); try plist.write(to: payload.appendingPathComponent("Demo.plist"))
        let jobs = InstallJobOrchestrator(repository: try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3")))
        var job = try await jobs.create(operation: .install)
        job = try await jobs.apply(.inputIdentified, to: job.id); job = try await jobs.apply(.packageClassified, to: job.id)
        let manifest = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Demo.zip", relativePath: "Demo.zip", kind: .zip, byteCount: 1, sha256: String(repeating: "d", count: 64))])
        let intake = E1InputIntakeResult(job: job, manifest: manifest, stagedDirectory: staging)
        let components = [
            E1PayloadComponentEvidence(relativePath: "Demo.dylib", kind: .dynamicLibrary, byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib), binaryEvidence: dylibIdentity),
            E1PayloadComponentEvidence(relativePath: "Demo.plist", kind: .filterPlist, byteCount: UInt64(plist.count), sha256: SHA256Digest.hex(plist))
        ]
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: manifest.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Demo.zip", kind: .zip, componentRootRelativePath: "payload", businessType: .plugin, components: components)],
            businessType: .plugin, components: components, diagnostics: [],
            pluginGroups: [.init(groupIdentifier: "demo", dylibPaths: ["Demo.zip/Demo.dylib"],
                plistPaths: ["Demo.zip/Demo.plist"], pairingStatus: .paired,
                filterTargetIdentifiers: ["com.example.target"])],
            classificationConfidence: .decisive)
        let inventory = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"), managedPackageProjectionOnly: true)
        let e6Authority = try SQLiteE6ManagedPackageRepository(databaseURL: root.appendingPathComponent("e6-managed.sqlite3"))
        let managedRepository = E6ManagedPackageRepositoryCoordinator(authoritative: e6Authority, projection: inventory)
        let installer = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: TransactionalFileSystemE6Adapter(
            allowedDestinationRoots: [destination], allowedArtifactRoots: [staging], backupRoot: backup)), registrar: managedRepository,
            environmentAdmission: Build24AllowManagedAdmission(), environmentSnapshotProvider: Build24FixedEnvironment(),
            dpkgPathOwnershipInspector: Build24ClearOwnership(), journal: PropertyListE6LifecycleJournalStore(root: root.appendingPathComponent("journal")))
        let workflow = ManagedPackageInstallWorkflow(preparation: ManagedPackagePreparationService(generatedRegistry: GeneratedPlistRegistryService(repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("generated.sqlite3")))), installer: installer, jobs: jobs)
        let preparedOutcome = try await workflow.prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        let prepared = try XCTUnwrap(preparedOutcome.preparedInstall)
        _ = try await workflow.install(prepared, jobID: job.id, userConfirmed: true)

        let scanner = Build24DuplicateLoosePluginScanner(dylibPath: destination.appendingPathComponent("Demo.dylib").path,
            plistPath: destination.appendingPathComponent("Demo.plist").path)
        let management = InventoryManagementService(repository: inventory, applicationScanner: Build24EmptyApplicationScanner(),
            pluginScanner: scanner, environmentDetector: DeviceEnvironmentDetector(), binaryDiscovery: NoopInventoryBinaryDiscovery())
        let report = try await management.scanInventory()
        XCTAssertEqual(report.plugins.count, 1)
        XCTAssertEqual(report.plugins[0].ownership, .injectManager)
        XCTAssertEqual(report.plugins[0].packageKind, .managedPackage)
        XCTAssertNotNil(report.plugins[0].managedPackageIdentifier)
        XCTAssertTrue(report.warnings.contains { $0.contains("重复的本地组件记录") })
    }
}

extension Build24ManagedPackageWorkflowTests {
    func testStandaloneDylibIsNotAutomaticallyAdmittedToManagedPackage() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let staging = root.appendingPathComponent("stage", isDirectory: true)
        let destination = root.appendingPathComponent("DynamicLibraries", isDirectory: true)
        try FileManager.default.createDirectory(at: staging, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destination, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let dylib = try Data(contentsOf: TestFixtures.url("real-plugin-BDTBNoAds.dylib"))
        try dylib.write(to: staging.appendingPathComponent("Standalone.dylib"))
        let job = InstallJob(operation: .install)
        let input = E1InputBatchManifest(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            suggestedTargetBundleIdentifier: "com.example.target",
            files: [.init(originalName: "Standalone.dylib", relativePath: "Standalone.dylib", kind: .dylib, byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib))])
        let intake = E1InputIntakeResult(job: job, manifest: input, stagedDirectory: staging)
        let component = E1PayloadComponentEvidence(relativePath: "Standalone.dylib", kind: .dynamicLibrary,
            byteCount: UInt64(dylib.count), sha256: SHA256Digest.hex(dylib))
        let analysis = E1PackageAnalysisResult(batchIdentifier: "batch", installJobIdentifier: job.id.rawValue,
            inputManifestDigest: input.evidenceDigest,
            inputs: [.init(stagedRelativePath: "Standalone.dylib", kind: .dylib, componentRootRelativePath: "", components: [component])],
            businessType: .unknown, components: [component], diagnostics: [])
        let service = ManagedPackagePreparationService(generatedRegistry: GeneratedPlistRegistryService(
            repository: try SQLiteGeneratedPlistRegistryRepository(databaseURL: root.appendingPathComponent("registry.sqlite3"))))
        let outcome = try await service.prepare(intake: intake, analysis: analysis, injectionDirectory: destination)
        XCTAssertEqual(outcome.route, .nonGreenRequired)
        XCTAssertNil(outcome.preparedInstall)
        XCTAssertTrue(outcome.diagnostics.joined().contains("单独 Dylib 不能自动准入 Managed"))
    }
}

extension Build24ManagedPackageWorkflowTests {
    func testInstallJobCanCancelPreparedManagedPlanWithoutLeavingPendingExecution() throws {
        var job = InstallJob(operation: .install)
        job = try InstallJobReducer.reduce(job, event: .inputIdentified)
        job = try InstallJobReducer.reduce(job, event: .packageClassified)
        job = try InstallJobReducer.reduce(job, event: .routeSelected)
        job = try InstallJobReducer.reduce(job, event: .analysisPrepared)
        job = try InstallJobReducer.reduce(job, event: .installationPlanned)
        job = try InstallJobReducer.reduce(job, event: .rejected(code: "MANAGED_INSTALL_CANCELLED_BY_USER"))
        XCTAssertEqual(job.state, .rejected)
        XCTAssertEqual(job.lastFailureCode, "MANAGED_INSTALL_CANCELLED_BY_USER")
    }
}


private func build24IdentityEvidence(_ data: Data) async throws -> BinaryEvidenceReport {
    try await DefaultBinaryIntelligenceCore().analyze(.init(
        inputID: "build24-green-path-identity", relativePath: "Demo.dylib", data: data,
        requestedCapabilities: [.machOHeader, .universalBinary, .loadCommands]))
}


private struct Build24FixedEnvironment: DeviceEnvironmentSnapshotProviding {
    func deviceEnvironmentSnapshot() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootless, jailbreakRoot: "/var/jb", rootSource: "Build24 fixture",
              osVersion: "test", architecture: "arm64", evidence: [])
    }
}

private struct Build24ClearOwnership: DPKGPathOwnershipInspecting {
    func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport {
        .init(state: .clear, checkedPathCount: paths.count)
    }
}
