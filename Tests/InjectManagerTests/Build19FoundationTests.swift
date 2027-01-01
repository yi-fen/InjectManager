import XCTest
@testable import InjectManager

final class Build19FoundationTests: XCTestCase {
    func testE1AcceptsDirectoryBundlesAndStagesNestedFiles() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let source = root.appendingPathComponent("Sample.app", isDirectory: true)
        try FileManager.default.createDirectory(at: source.appendingPathComponent("Frameworks/Test.framework", isDirectory: true), withIntermediateDirectories: true)
        try Data("bundle metadata".utf8).write(to: source.appendingPathComponent("Info.plist"))
        try Data([0xCF,0xFA,0xED,0xFE,1,2,3,4]).write(to: source.appendingPathComponent("Frameworks/Test.framework/Test"))
        defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let intake = E1InputIntakeService(stagingRoot: root.appendingPathComponent("Staged"), jobs: InstallJobOrchestrator(repository: jobs))
        let result = try await intake.accept([source], suggestedTargetBundleIdentifier: nil)
        XCTAssertEqual(result.manifest.files.first?.kind, .applicationBundle)
        XCTAssertTrue(FileManager.default.fileExists(atPath: result.stagedDirectory.appendingPathComponent("Sample.app/Info.plist").path))
        XCTAssertTrue(FileManager.default.fileExists(atPath: result.stagedDirectory.appendingPathComponent("Sample.app/Frameworks/Test.framework/Test").path))
    }

    func testE1AcceptsUnknownRegularFilesForManualClassification() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("payload.dat")
        try Data("not a known container".utf8).write(to: source)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let service = E1InputIntakeService(stagingRoot: root.appendingPathComponent("Staged"), jobs: InstallJobOrchestrator(repository: jobs))
        let result = try await service.accept([source], suggestedTargetBundleIdentifier: nil)
        XCTAssertEqual(result.manifest.files.first?.kind, .unknown)
    }

    func testDyldSharedCacheHeaderAnalyzerExtractsBoundedMappingEvidence() throws {
        var data = Data(repeating: 0, count: 0x100)
        let magic = Array("dyld_v1  arm64e".utf8)
        data.replaceSubrange(0..<magic.count, with: magic)
        func put32(_ value: UInt32, _ offset: Int) {
            for i in 0..<4 { data[offset + i] = UInt8((value >> (i * 8)) & 0xff) }
        }
        func put64(_ value: UInt64, _ offset: Int) {
            for i in 0..<8 { data[offset + i] = UInt8((value >> (i * 8)) & 0xff) }
        }
        put32(0x80, 0x10); put32(1, 0x14); put32(2, 0x1c)
        put64(0x180000000, 0x80); put64(0x2000, 0x88); put64(0x100, 0x90)
        put32(5, 0x98); put32(5, 0x9c)
        let report = try DyldSharedCacheHeaderAnalyzer().analyze(.init(inputID: "fixture", data: data))
        XCTAssertEqual(report.mappingCount, 1)
        XCTAssertEqual(report.imageCount, 2)
        XCTAssertEqual(report.mappings.first?.address, 0x180000000)
        XCTAssertEqual(report.mappings.first?.size, 0x2000)
    }

    func testDPKGAdapterDefaultIsUnavailableAndNeverClaimsInstall() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try Data("fake deb".utf8).write(to: root)
        defer { try? FileManager.default.removeItem(at: root) }
        let digest = try SHA256Digest.fileHex(at: root).digest
        let result = try await E6DPKGPackageInstallationService(manager: UnavailableDPKGPackageManagerAdapter())
            .install(.init(stagedDEBPath: root.path, sha256: digest, packageIdentifier: "com.example.test", version: "1"))
        XCTAssertEqual(result.state, .unavailable)
    }

    func testRepositoryPackagesParserAndDebianVersionComparator() throws {
        let repository = RepositoryRecord(name: "Test", baseURL: "https://repo.example/")
        let stanza = """
        Package: com.example.plugin
        Version: 1.1-1
        Architecture: iphoneos-arm64
        Filename: debs/com.example.plugin.deb
        Size: 123
        SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

        """
        let records = try RepositoryPackagesIndexParser().parse(Data(stanza.utf8), repository: repository)
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records.first?.packageIdentifier, "com.example.plugin")
        XCTAssertEqual(DebianVersionComparator().compare("1.0~beta1", "1.0"), .orderedAscending)
    }

    func testE9SQLiteCatalogPersistsRepositoriesAndRemotePackagesSeparately() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteRepositoryCatalogRepository(databaseURL: root.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Example", baseURL: "https://repo.example/", trustedKeyringPath: "/keys/repo.gpg")
        try await repository.upsert(source)
        let package = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.plugin", name: "Example Plugin", version: "1.2-1",
            architecture: "iphoneos-arm64", section: "Tweaks", maintainer: "Test", author: nil,
            description: "Remote only", filename: "debs/plugin.deb", size: 100,
            sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example/debs/plugin.deb")!)
        try await repository.replacePackages(repositoryID: source.id, records: [package])
        let sources = try await repository.repositories()
        let packages = try await repository.packages(repositoryID: source.id)
        XCTAssertEqual(sources.count, 1)
        XCTAssertEqual(packages.first?.packageIdentifier, "com.example.plugin")
        try await repository.remove(identifier: source.id)
        let remaining = try await repository.repositories()
        XCTAssertTrue(remaining.isEmpty)
    }

    func testE6ManagedInstallerRegistersOnlyAfterVerifiedDeploymentReceipt() async throws {
        let hash = String(repeating: "b", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: "plugin:example",
            sourceRelativePath: "Payload/Example.dylib", destinationPath: "/var/jb/usr/lib/Example.dylib",
            componentKind: "dylib", sha256: hash)
        let identity = ManagedPluginIdentityDescriptor(pluginIdentifier: "plugin:example", displayName: "Example",
            source: .init(kind: .localImport, originalFileName: "Example.dylib", originalInputSHA256: hash),
            dylibs: [.init(componentRelativePath: "Payload/Example.dylib", sha256: hash, architecture: "arm64")])
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.example",
            inputFormat: .dylib, originalFileName: "Example.dylib", originalInputSHA256: hash,
            pluginIdentifiers: ["plugin:example"], components: [component], pluginIdentityDescriptors: [identity])
        let plan = E6DeploymentPlan(jobID: InstallJobID(), packageIdentity: manifest.managedPackageIdentifier,
            operations: [.init(absoluteVerifiedDestination: component.destinationPath, artifactReference: "/staged/Example.dylib",
                expectedSHA256: hash, operationKind: .install)], pluginIdentityDescriptors: [identity])
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier,
            displayName: "Example", originalFileName: "Example.dylib", originalInputSHA256: hash,
            inputFormat: .dylib, manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: "pending",
            pluginIdentifiers: manifest.pluginIdentifiers, pluginIdentityDescriptors: [identity])
        let registrar = RecordingManagedPackageRegistrar()
        let installer = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: SuccessfulE6Writer()),
            registrar: registrar, environmentAdmission: AllowManagedEnvironmentAdmission(),
            environmentSnapshotProvider: Build19FixedEnvironment(), dpkgPathOwnershipInspector: Build19ClearOwnership())
        let receipt = try await installer.install(manifest: manifest, record: record, plan: plan)
        XCTAssertTrue(receipt.isDeploymentVerified)
        let registrationCount = await registrar.count()
        XCTAssertEqual(registrationCount, 1)
    }
    func testE6RejectsNewManagedPluginInstallWithoutIdentitySnapshot() async throws {
        let hash = String(repeating: "b", count: 64)
        let component = ManagedPackageManifestComponent(pluginIdentifier: "plugin:missing", sourceRelativePath: "Demo.dylib",
            destinationPath: "/var/jb/usr/lib/Demo.dylib", componentKind: "dylib", sha256: hash)
        let manifest = ManagedPackageManifest(managedPackageIdentifier: "im.managed.missing", inputFormat: .dylib,
            originalFileName: "Demo.dylib", originalInputSHA256: hash, pluginIdentifiers: ["plugin:missing"], components: [component])
        let jobID = InstallJobID()
        let plan = E6DeploymentPlan(jobID: jobID, packageIdentity: manifest.managedPackageIdentifier,
            operations: [.init(absoluteVerifiedDestination: component.destinationPath, artifactReference: "/staged/Demo.dylib",
                expectedSHA256: hash, operationKind: .install)])
        let record = ManagedPackageRecord(managedPackageIdentifier: manifest.managedPackageIdentifier, displayName: "Missing Identity",
            originalFileName: "Demo.dylib", originalInputSHA256: hash, inputFormat: .dylib,
            manifestIdentifier: manifest.manifestIdentifier, receiptIdentifier: "pending", pluginIdentifiers: ["plugin:missing"])
        let registrar = RecordingManagedPackageRegistrar()
        let installer = E6ManagedPackageInstaller(deployment: E6PackageDeploymentService(writer: SuccessfulE6Writer()),
            registrar: registrar, environmentAdmission: AllowManagedEnvironmentAdmission())
        do {
            _ = try await installer.install(manifest: manifest, record: record, plan: plan)
            XCTFail("New Managed plugin installation must carry a complete identity descriptor.")
        } catch let error as E6ManagedPackageInstallError {
            XCTAssertEqual(error, .invalidManifest)
        }
        let count = await registrar.count()
        XCTAssertEqual(count, 0)
    }

    func testE1RoutesDyldSharedCacheInputThroughBinaryIntelligenceCore() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        var data = Data(repeating: 0, count: 0x100)
        let magic = Array("dyld_v1  arm64e".utf8)
        data.replaceSubrange(0..<magic.count, with: magic)
        func put32(_ value: UInt32, _ offset: Int) {
            for i in 0..<4 { data[offset + i] = UInt8((value >> (i * 8)) & 0xff) }
        }
        func put64(_ value: UInt64, _ offset: Int) {
            for i in 0..<8 { data[offset + i] = UInt8((value >> (i * 8)) & 0xff) }
        }
        put32(0x80, 0x10); put32(1, 0x14); put32(1, 0x1c)
        put64(0x180000000, 0x80); put64(0x1000, 0x88); put64(0x100, 0x90)
        let source = root.appendingPathComponent("dyld_shared_cache_arm64e")
        try data.write(to: source)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("Staged"), jobs: orchestrator)
            .accept([source], suggestedTargetBundleIdentifier: nil)
        XCTAssertEqual(intake.manifest.files.first?.kind, .dyldSharedCache)
        let analyzed = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator).analyze(intake)
        XCTAssertEqual(analyzed.inputs.first?.sharedCacheEvidence?.mappingCount, 1)
    }
}


private struct SuccessfulE6Writer: E6SystemWritePort, E6DeploymentRollbackPort {
    func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        let artifacts = plan.operations.map {
            E6DeploymentArtifactReceipt(destinationPath: $0.destinationPath, backupPath: nil,
                previousSHA256: nil, installedSHA256: $0.expectedSHA256)
        }
        return .init(transactionID: plan.jobID.rawValue, completedOperationCount: plan.operations.count,
                     verifiedSHA256: plan.operations.map(\.expectedSHA256), artifacts: artifacts)
    }
    func rollback(_ receipt: E6DeploymentReceipt) throws {}
}
private actor RecordingManagedPackageRegistrar: E6ManagedPackageRegistrationPort {
    private var registrations = 0
    func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                         receipt: ManagedInstallReceipt) async throws {
        guard receipt.isDeploymentVerified else { throw ManagedPackageRegistrationError.unverifiedReceipt }
        registrations += 1
    }
    func count() -> Int { registrations }
}

private struct AllowManagedEnvironmentAdmission: ManagedPackageEnvironmentAdmissionProviding {
    func managedPackageInstallationAdmission() async -> ManagedPackageEnvironmentAdmission { .allowed }


}


private struct Build19FixedEnvironment: DeviceEnvironmentSnapshotProviding {
    func deviceEnvironmentSnapshot() async -> DeviceEnvironmentSnapshot {
        .init(environment: .rootless, jailbreakRoot: "/var/jb", rootSource: "Build19 fixture",
              osVersion: "test", architecture: "arm64", evidence: [])
    }
}

private struct Build19ClearOwnership: DPKGPathOwnershipInspecting {
    func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport {
        .init(state: .clear, checkedPathCount: paths.count)
    }
}
