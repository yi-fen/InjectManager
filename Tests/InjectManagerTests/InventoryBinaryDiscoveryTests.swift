import XCTest
import CSQLite
@testable import InjectManager

final class InventoryBinaryDiscoveryTests: XCTestCase {
    func testApplicationAndPluginInventoryBothUseSharedCoreAndReturnEvidence() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryBinaryDiscovery-\(UUID().uuidString)", isDirectory: true)
        let appBundle = root.appendingPathComponent("Sample.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appBundle, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let executable = appBundle.appendingPathComponent("Sample")
        let bytes = minimalARM64MachO()
        try bytes.write(to: executable)
        let info: [String: Any] = ["CFBundleIdentifier": "com.example.sample", "CFBundleExecutable": "Sample", "CFBundleName": "Sample"]
        let plist = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try plist.write(to: appBundle.appendingPathComponent("Info.plist"))

        let app = InventoryApplication(bundleIdentifier: "com.example.sample", displayName: "Sample",
            bundlePath: appBundle.path, isSystemApplication: false, isVerified: true,
            executableName: "Sample", executablePath: executable.path)
        let plugin = InventoryPlugin(identifier: "plugin.sample", displayName: "Sample Plugin",
            ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Sample.dylib", kind: "Dylib", path: executable.path)],
            isVerified: false)

        let discovery = DefaultInventoryBinaryDiscovery(gateway: BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore()))
        let result = await discovery.enrich(applications: [app], plugins: [plugin])

        XCTAssertEqual(result.applications.count, 1)
        XCTAssertEqual(result.plugins.count, 1)
        XCTAssertEqual(result.presentationByOwner["app:com.example.sample"]?.count, 1)
        XCTAssertEqual(result.presentationByOwner["plugin:plugin.sample"]?.count, 1)
        XCTAssertEqual(result.presentationByOwner["app:com.example.sample"]?.first?.architectures, ["arm64"])
        XCTAssertEqual(result.presentationByOwner["plugin:plugin.sample"]?.first?.sha256.count, 64)
        XCTAssertFalse(result.presentationByOwner["app:com.example.sample"]?.first?.hasObjectiveCSectionEvidence ?? true)
        XCTAssertTrue(result.warnings.isEmpty)
    }

    func testScannerFindsAllNestedAndHiddenMachOFilesInAppAndPluginTrees() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryRecursiveMachO-\(UUID().uuidString)", isDirectory: true)
        let appRoot = root.appendingPathComponent("Deep.app", isDirectory: true)
        let pluginRoot = root.appendingPathComponent("Plugin.bundle", isDirectory: true)
        try FileManager.default.createDirectory(at: appRoot.appendingPathComponent("Custom/.hidden", isDirectory: true), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: pluginRoot.appendingPathComponent("Nested/Private", isDirectory: true), withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let main = appRoot.appendingPathComponent("Deep")
        let appNested = appRoot.appendingPathComponent("Custom/.hidden/UnexpectedMachO")
        let pluginNested = pluginRoot.appendingPathComponent("Nested/Private/PluginPayload")
        let bytes = minimalARM64MachO()
        try bytes.write(to: main); try bytes.write(to: appNested); try bytes.write(to: pluginNested)
        let app = InventoryApplication(bundleIdentifier: "com.example.deep", displayName: "Deep",
            bundlePath: appRoot.path, isSystemApplication: false, isVerified: true,
            executableName: "Deep", executablePath: main.path)
        let plugin = InventoryPlugin(identifier: "plugin.deep", displayName: "Deep Plugin",
            ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Plugin bundle", kind: "Bundle", path: pluginRoot.path)], isVerified: false)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore()))
        let result = await discovery.enrich(applications: [app], plugins: [plugin],
            scanSession: BinaryIntelligenceScanSession(identifier: "recursive-macho", trigger: .pageEntry))
        XCTAssertEqual(result.presentationByOwner["app:com.example.deep"]?.count, 2)
        XCTAssertEqual(result.presentationByOwner["plugin:plugin.deep"]?.count, 1)
        XCTAssertTrue(result.presentationByOwner["app:com.example.deep"]?.contains { $0.relativePath.contains(".hidden/UnexpectedMachO") } == true)
    }

    func testNonMachOComponentDoesNotConsumePluginBICEvidenceBudget() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryBudget-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let resource = root.appendingPathComponent("Readme.txt")
        try Data("not a Mach-O".utf8).write(to: resource)
        let image = root.appendingPathComponent("Plugin.dylib")
        let bytes = minimalARM64MachO()
        try bytes.write(to: image)
        let plugin = InventoryPlugin(identifier: "plugin.budget", displayName: "Budget Plugin",
            ownership: .unknown, packageKind: .unknown,
            components: [InventoryComponent(name: "Readme", kind: "Resource", path: resource.path),
                         InventoryComponent(name: "Plugin.dylib", kind: "Dylib", path: image.path)], isVerified: false)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore()), maximumImagesPerPlugin: 1,
            maximumTotalPluginImages: 1)
        let result = await discovery.enrich(applications: [], plugins: [plugin],
            scanSession: BinaryIntelligenceScanSession(identifier: "budget-test", trigger: .pageEntry))
        XCTAssertEqual(result.presentationByOwner["plugin:plugin.budget"]?.count, 1)
        XCTAssertEqual(result.presentationByOwner["plugin:plugin.budget"]?.first?.sha256, SHA256Hasher.hash(bytes))
        XCTAssertFalse(result.warnings.contains { $0.contains("达到扫描上限") })
    }

    func testBICEvidenceBudgetNeverRemovesPluginInventoryRows() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryCoverage-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        var plugins: [InventoryPlugin] = []
        for index in 0..<2 {
            let image = root.appendingPathComponent("Plugin\(index).dylib")
            try minimalARM64MachO().write(to: image)
            plugins.append(InventoryPlugin(identifier: "plugin.coverage.\(index)", displayName: "Plugin \(index)",
                ownership: .unknown, packageKind: .unknown,
                components: [InventoryComponent(name: image.lastPathComponent, kind: "Dylib", path: image.path)], isVerified: false))
        }
        let discovery = DefaultInventoryBinaryDiscovery(gateway: BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore()), maximumImagesPerPlugin: 1,
            maximumTotalPluginImages: 1)
        let result = await discovery.enrich(applications: [], plugins: plugins,
            scanSession: BinaryIntelligenceScanSession(identifier: "coverage-budget", trigger: .pageEntry))
        XCTAssertEqual(result.plugins.count, 2, "BIC budget must not reduce E8 inventory identity coverage")
        XCTAssertEqual(result.presentationByOwner.values.reduce(0) { $0 + $1.count }, 1)
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        try await repository.replacePlugins(result.plugins,
            metadata: InventoryScanMetadata(source: "coverage-test", isAuthoritative: true, isComplete: true))
        let persistedPlugins = try await repository.plugins()
        XCTAssertEqual(persistedPlugins.count, 2)
    }

    func testInventoryScannerPersistsEvidenceWithUnifiedScanSessionAndTargetIdentity() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryScanSession-\(UUID().uuidString)", isDirectory: true)
        let appBundle = root.appendingPathComponent("Session.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appBundle, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let executable = appBundle.appendingPathComponent("Session")
        let bytes = minimalARM64MachO()
        try bytes.write(to: executable)
        let app = InventoryApplication(bundleIdentifier: "com.example.session", displayName: "Session",
            bundlePath: appBundle.path, isSystemApplication: false, isVerified: true,
            executableName: "Session", executablePath: executable.path)
        let session = BinaryIntelligenceScanSession(identifier: "inventory-session-77",
            startedAt: Date(timeIntervalSince1970: 1_700_000_100), trigger: .userRefresh)
        let database = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BICSharedTechnical.sqlite"))
        let gateway = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore(), evidenceRepository: database)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: gateway)
        _ = await discovery.enrich(applications: [app], plugins: [], scanSession: session)
        let record = try await database.find(domain: .machO, contentSHA256: SHA256Hasher.hash(bytes),
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.machOHeader], now: Date(timeIntervalSince1970: 2_200_000_000))
        XCTAssertEqual(record?.scanSessionID, session.identifier)
        XCTAssertEqual(record?.scanSessionStartedAt, session.startedAt)
        XCTAssertEqual(record?.targetIdentity, "com.example.session")
        XCTAssertEqual(record?.evidenceSource, BinaryIntelligenceConsumer.applicationInventoryScanner.rawValue)
        XCTAssertEqual(record?.freshnessMode, .identityValidated)
        XCTAssertEqual(record?.capabilities, BinaryIntelligenceCapabilityCatalog.machOCanonicalCapabilities)
        let objcRecord = try await database.find(domain: .objectiveCRuntime, contentSHA256: SHA256Hasher.hash(bytes),
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: BinaryIntelligenceCapabilityCatalog.objectiveCCanonicalCapabilities, now: Date())
        XCTAssertEqual(objcRecord?.capabilities, BinaryIntelligenceCapabilityCatalog.objectiveCCanonicalCapabilities)
    }

    func testOnDemandDeepAnalysisUsesBICAndPersistsCapabilityCoverage() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryOnDemand-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let image = root.appendingPathComponent("Target")
        let bytes = minimalARM64MachO()
        try bytes.write(to: image)
        let database = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("bic.sqlite"))
        let gateway = BinaryIntelligenceRequestCoordinator(core: DefaultBinaryIntelligenceCore(), evidenceRepository: database)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: gateway)
        let session = BinaryIntelligenceScanSession(identifier: "detail-session", trigger: .detailEntry)
        let deep: Set<BinaryAnalysisCapability> = [.machOHeader, .loadCommands, .objectiveCSections, .objectiveCMetadata, .symbolTable, .exports, .binds, .linkEdit, .chainedFixups]
        let records = await discovery.analyzeOnDemand(paths: [image.path], ownerIdentity: "com.example.target",
            consumer: .applicationDetail, capabilities: deep, scanSession: session)
        XCTAssertEqual(records.count, 1)
        XCTAssertEqual(records[0].sha256, SHA256Hasher.hash(bytes))
        XCTAssertTrue(records[0].availableCapabilities.contains("objectiveCMetadata"))
        let persisted = try await database.find(domain: .objectiveCRuntime, contentSHA256: SHA256Hasher.hash(bytes),
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion, schemaVersion: BinaryEvidenceReport.currentSchemaVersion,
            requiredCapabilities: [.objectiveCMetadata], now: .now)
        XCTAssertEqual(persisted?.scanSessionID, "detail-session")
        XCTAssertEqual(persisted?.evidenceSource, BinaryIntelligenceConsumer.applicationDetail.rawValue)
    }

    func testAssociationJoinPreservesInventoryIdentityWithoutEmbeddingBICEvidence() async throws {
        let plugin = InventoryPlugin(identifier: "plugin.sample", displayName: "Sample Plugin",
            ownership: .unknown, packageKind: .unknown, components: [], isVerified: false)
        let joined = InventoryAssociationIntegrityAuditor().audit(index: InventoryDiscoveryIndex(applications: [], plugins: [plugin]))
        XCTAssertEqual(joined.plugins.first?.identifier, plugin.identifier)
    }

    func testE8DoesNotPersistBICEvidenceAndDropsLegacyProjectionTable() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryEvidenceDB-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let database = root.appendingPathComponent("inventory.sqlite3")
        // Simulate a pre-R4 E8 database with the forbidden technical-evidence table.
        var raw: OpaquePointer?
        XCTAssertEqual(sqlite3_open(database.path, &raw), SQLITE_OK)
        if let raw {
            XCTAssertEqual(sqlite3_exec(raw, "CREATE TABLE inventory_binary_evidence(owner_kind TEXT, owner_id TEXT, relative_path TEXT, evidence_json TEXT, updated_at REAL); INSERT INTO inventory_binary_evidence VALUES('application','com.old','Old','{}',1);", nil, nil, nil), SQLITE_OK)
            sqlite3_close(raw)
        }
        let repository = try SQLiteInventoryRepository(databaseURL: database)
        let app = InventoryApplication(bundleIdentifier: "com.example.sample", displayName: "Sample",
            bundlePath: "/Applications/Sample.app", isSystemApplication: false, isVerified: true,
            executableName: "Sample", executablePath: "/Applications/Sample.app/Sample")
        let metadata = InventoryScanMetadata(source: "test", isAuthoritative: true, isComplete: true)
        try await repository.replaceApplications([app], metadata: metadata)
        let loadedApplications = try await repository.applications()
        XCTAssertEqual(loadedApplications.first?.bundleIdentifier, app.bundleIdentifier)
        var check: OpaquePointer?
        XCTAssertEqual(sqlite3_open(database.path, &check), SQLITE_OK)
        if let check {
            var statement: OpaquePointer?
            XCTAssertEqual(sqlite3_prepare_v2(check, "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='inventory_binary_evidence';", -1, &statement, nil), SQLITE_OK)
            XCTAssertEqual(sqlite3_step(statement), SQLITE_ROW)
            XCTAssertEqual(sqlite3_column_int(statement, 0), 0)
            sqlite3_finalize(statement); sqlite3_close(check)
        }
    }

    func testUserInventoryRefreshReusesPersistedBICEvidenceInsteadOfForcingReanalysis() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("InventoryRefreshReuse-\(UUID().uuidString)", isDirectory: true)
        let appBundle = root.appendingPathComponent("Refresh.app", isDirectory: true)
        try FileManager.default.createDirectory(at: appBundle, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fixture = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .appendingPathComponent("Fixtures/real-libcrypto.dylib")
        let executable = appBundle.appendingPathComponent("Refresh")
        try FileManager.default.copyItem(at: fixture, to: executable)
        let app = InventoryApplication(bundleIdentifier: "com.example.refresh", displayName: "Refresh",
            bundlePath: appBundle.path, isSystemApplication: false, isVerified: true,
            executableName: "Refresh", executablePath: executable.path)

        let database = try SQLiteBinaryIntelligenceEvidenceRepository(databaseURL: root.appendingPathComponent("BICSharedTechnical.sqlite"))
        let core = InventoryRefreshCountingCore()
        let gateway = BinaryIntelligenceRequestCoordinator(core: core, evidenceRepository: database)
        let discovery = DefaultInventoryBinaryDiscovery(gateway: gateway)
        let first = BinaryIntelligenceScanSession(identifier: "inventory-refresh-first", trigger: .userRefresh)
        let second = BinaryIntelligenceScanSession(identifier: "inventory-refresh-second", trigger: .userRefresh)

        let firstResult = await discovery.enrich(applications: [app], plugins: [], scanSession: first)
        XCTAssertEqual(firstResult.presentationByOwner["app:com.example.refresh"]?.count, 1)
        let secondResult = await discovery.enrich(applications: [app], plugins: [], scanSession: second)
        XCTAssertEqual(secondResult.presentationByOwner["app:com.example.refresh"]?.count, 1)
        let analysisCount = await core.analysisCount()
        XCTAssertEqual(analysisCount, 1,
            "Refreshing inventory must reuse content-identical persisted BIC evidence")

        let digest = SHA256Hasher.hash(try Data(contentsOf: executable))
        let records = try await database.findAllCoverage(domain: .machO, contentSHA256: digest,
            analyzerVersion: DefaultBinaryIntelligenceCore.analyzerVersion,
            schemaVersion: BinaryEvidenceReport.currentSchemaVersion, now: .now)
        XCTAssertFalse(records.isEmpty, "Scanner evidence must remain persisted in the BIC technical database")
    }

    private func minimalARM64MachO() -> Data {
        var bytes = Data([0xcf, 0xfa, 0xed, 0xfe])
        func append32(_ value: UInt32) {
            for shift in stride(from: 0, through: 24, by: 8) { bytes.append(UInt8((value >> UInt32(shift)) & 0xff)) }
        }
        append32(0x0100000c); append32(0); append32(6); append32(0); append32(0); append32(0); append32(0)
        return bytes
    }
}

private actor InventoryRefreshCountingCore: BinaryIntelligencePort {
    private let underlying = DefaultBinaryIntelligenceCore()
    private var count = 0

    func analyze(_ request: BinaryAnalysisRequest) async throws -> BinaryEvidenceReport {
        count += 1
        return try await underlying.analyze(request)
    }

    func analysisCount() -> Int { count }
}
