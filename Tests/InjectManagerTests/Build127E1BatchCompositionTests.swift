import XCTest
@testable import InjectManager

final class Build127E1BatchCompositionTests: XCTestCase {
    private func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Build127-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    private func writeFilter(_ bundles: [String], to url: URL) throws {
        let value: [String: Any] = ["Filter": ["Bundles": bundles]]
        let data = try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
        try data.write(to: url)
    }

    func testMultipleStandaloneDylibAndPlistPairsAreGroupedIndependently() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let source = TestFixtures.url("real-plugin-KSong.dylib")
        for name in ["Alpha", "Beta"] {
            try Data(contentsOf: source).write(to: root.appendingPathComponent("\(name).dylib"))
            try writeFilter(["com.example.\(name.lowercased())"], to: root.appendingPathComponent("\(name).plist"))
        }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("stage"), jobs: orchestrator)
            .accept(["Alpha.dylib", "Alpha.plist", "Beta.dylib", "Beta.plist"].map { root.appendingPathComponent($0) }, suggestedTargetBundleIdentifier: nil)
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)
            .analyze(intake, depth: .installationPreflight)
        XCTAssertEqual(result.batchComposition, .standaloneComponents)
        XCTAssertEqual(result.businessType, .plugin)
        XCTAssertEqual(result.classificationConfidence, .decisive)
        XCTAssertEqual(result.pluginGroups.count, 2)
        XCTAssertTrue(result.pluginGroups.allSatisfy { $0.pairingStatus == .paired })
        XCTAssertEqual(Set(result.pluginGroups.flatMap(\.filterTargetIdentifiers)), Set(["com.example.alpha", "com.example.beta"]))
    }

    func testSingleZIPCanExposeMultipleIndependentPluginGroups() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("stage"), jobs: orchestrator)
            .accept([TestFixtures.url("multi-plugin-pairs.zip")], suggestedTargetBundleIdentifier: nil)
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)
            .analyze(intake, depth: .installationPreflight)
        XCTAssertEqual(result.batchComposition, .singleZIP)
        XCTAssertEqual(result.businessType, .plugin)
        XCTAssertEqual(result.classificationConfidence, .decisive)
        XCTAssertEqual(result.pluginGroups.count, 2)
        XCTAssertTrue(result.pluginGroups.allSatisfy { $0.pairingStatus == .paired })
        XCTAssertEqual(Set(result.pluginGroups.flatMap(\.filterTargetIdentifiers)), Set(["com.example.alpha", "com.example.beta"]))
    }

    func testE1ConfirmsIncompleteDEBBusinessTypesWithoutTreatingMissingPluginPlistAsSoftware() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intakeService = E1InputIntakeService(stagingRoot: root.appendingPathComponent("stage"), jobs: orchestrator)
        let analyzer = makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)

        let pluginIntake = try await intakeService.accept([TestFixtures.url("incomplete-plugin-data-only.deb")], suggestedTargetBundleIdentifier: nil)
        let plugin = try await analyzer.analyze(pluginIntake, depth: .installationPreflight)
        XCTAssertEqual(plugin.businessType, .plugin)
        XCTAssertEqual(plugin.classificationConfidence, .decisive)
        XCTAssertEqual(plugin.inputs.first?.debEvidence?.integrity, .incompleteUsable)
        XCTAssertTrue(plugin.pluginGroups.contains { $0.pairingStatus == .missingPlist })

        let softwareIntake = try await intakeService.accept([TestFixtures.url("incomplete-software-data-only.deb")], suggestedTargetBundleIdentifier: nil)
        let software = try await analyzer.analyze(softwareIntake, depth: .installationPreflight)
        XCTAssertEqual(software.businessType, .software)
        XCTAssertEqual(software.classificationConfidence, .decisive)
        XCTAssertEqual(software.inputs.first?.debEvidence?.integrity, .incompleteUsable)
    }

    func testSingleDylibWithoutPlistIsNotMisclassifiedAsPlugin() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let dylib = root.appendingPathComponent("Orphan.dylib")
        try Data(contentsOf: TestFixtures.url("real-plugin-KSong.dylib")).write(to: dylib)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("stage"), jobs: orchestrator)
            .accept([dylib], suggestedTargetBundleIdentifier: nil)
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)
            .analyze(intake, depth: .installationPreflight)
        XCTAssertEqual(result.businessType, .unknown)
        XCTAssertEqual(result.classificationConfidence, .insufficient)
        XCTAssertEqual(result.pluginGroups.first?.pairingStatus, .missingPlist)
    }

    func testGenericPlistIsRetainedAsPropertyListButNeverFilterPairingInput() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let plist = root.appendingPathComponent("Info.plist")
        let data = try PropertyListSerialization.data(fromPropertyList: ["CFBundleIdentifier": "com.example.app"], format: .xml, options: 0)
        try data.write(to: plist)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("stage"), jobs: orchestrator)
            .accept([plist], suggestedTargetBundleIdentifier: nil)
        XCTAssertEqual(intake.manifest.files.first?.kind, .propertyList)
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)
            .analyze(intake, depth: .installationPreflight)
        XCTAssertTrue(result.pluginGroups.isEmpty)
        XCTAssertEqual(result.businessType, .unknown)
        XCTAssertEqual(result.components.first?.kind, .resource)
    }

    func testGenericOrMalformedPlistCannotBecomeFilterEvidence() throws {
        let generic = try PropertyListSerialization.data(fromPropertyList: ["Name": "Not a Filter"], format: .xml, options: 0)
        XCTAssertFalse(E1FilterPlistInspector.inspect(generic).isValidFilter)
        let malformedFilter = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": "not-an-array"]], format: .xml, options: 0)
        XCTAssertFalse(E1FilterPlistInspector.inspect(malformedFilter).isValidFilter)
        let valid = try PropertyListSerialization.data(fromPropertyList: ["Filter": ["Bundles": ["com.example.target"]]], format: .xml, options: 0)
        XCTAssertTrue(E1FilterPlistInspector.inspect(valid).isValidFilter)
        XCTAssertEqual(E1FilterPlistInspector.inspect(valid).targetIdentifiers, ["com.example.target"])
    }
}
