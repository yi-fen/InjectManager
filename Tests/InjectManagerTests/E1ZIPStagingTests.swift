import XCTest
@testable import InjectManager

final class E1ZIPStagingTests: XCTestCase {
    func testBuild38NativePairZIPPassesSafeExtraction() throws {
        let source = TestFixtures.url("native-pair.zip")
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        let report = try DefaultComponentSafeStager().stage(inputs: [source], to: destination)
        XCTAssertFalse(report.entries.isEmpty)
        XCTAssertTrue(report.entries.contains { $0.kind == .file })
        XCTAssertTrue(FileManager.default.fileExists(atPath: report.manifestURL.path))
    }

    func testBuild38ZIPSymlinkEntryIsRejected() throws {
        let source = TestFixtures.url("symlink.zip")
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        XCTAssertThrowsError(try DefaultComponentSafeStager().stage(inputs: [source], to: destination))
    }

    func testZIPWithoutExplicitDirectoryEntriesIsAccepted() throws {
        let source = TestFixtures.url("bundle-no-directory-entry.zip")
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: destination) }
        let report = try DefaultComponentSafeStager().stage(inputs: [source], to: destination)
        XCTAssertTrue(report.entries.contains { $0.kind == .file })
    }
}

extension E1ZIPStagingTests {
    func testE1PackageAnalysisIntegratesZIPComponentsAndPersistsResult() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intakeService = E1InputIntakeService(stagingRoot: root.appendingPathComponent("StagedInputs"), jobs: orchestrator)
        let source = TestFixtures.url("native-pair.zip")
        let intake = try await intakeService.accept([source], suggestedTargetBundleIdentifier: "com.example.target")
        let result = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator).analyze(intake)
        XCTAssertEqual(result.businessType, .plugin)
        let persisted = try await jobs.find(id: intake.job.id)
        XCTAssertEqual(persisted?.state, .packageClassified)
        XCTAssertEqual(result.components.count, 2)
        XCTAssertTrue(FileManager.default.fileExists(atPath: intake.stagedDirectory.appendingPathComponent("e1-analysis.plist").path))
    }
}
