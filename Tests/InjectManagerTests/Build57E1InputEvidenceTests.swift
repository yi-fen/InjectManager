import XCTest
@testable import InjectManager

final class Build57E1InputEvidenceTests: XCTestCase {
    private func makeRoot() throws -> URL {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-build57-e1-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        return root
    }

    func testE1DirectoryEvidenceIncludesEmptyDirectoriesAndZeroLengthFiles() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("Example.app", isDirectory: true)
        try FileManager.default.createDirectory(at: source.appendingPathComponent("Empty", isDirectory: true), withIntermediateDirectories: true)
        try Data("bundle".utf8).write(to: source.appendingPathComponent("Info.plist"))
        XCTAssertTrue(FileManager.default.createFile(atPath: source.appendingPathComponent("zero.dat").path, contents: Data()))

        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"),
            jobs: InstallJobOrchestrator(repository: jobs)).accept([source], suggestedTargetBundleIdentifier: nil)

        let entry = try XCTUnwrap(intake.manifest.files.first)
        XCTAssertEqual(intake.manifest.schemaVersion, 3)
        XCTAssertTrue(intake.manifest.hasValidEvidenceDigest())
        XCTAssertEqual(entry.entryCount, 4, "root + Info.plist + empty directory + zero-length file")
        XCTAssertEqual(entry.byteCount, UInt64("bundle".utf8.count))
        XCTAssertEqual(entry.sha256, entry.directoryEvidenceSHA256)
        try E1InputEvidenceVerifier.verify(intake)
    }

    func testE1EvidenceVerifierRejectsStagedFileMutationBeforeAnalysis() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("payload.bin")
        try Data("original bytes".utf8).write(to: source)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"),
            jobs: InstallJobOrchestrator(repository: jobs)).accept([source], suggestedTargetBundleIdentifier: nil)
        try E1InputEvidenceVerifier.verify(intake)

        let staged = intake.stagedDirectory.appendingPathComponent("payload.bin")
        try Data("mutated bytes".utf8).write(to: staged)
        do {
            _ = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore()).analyze(intake)
            XCTFail("analysis must not consume a mutated staged input")
        } catch { }
    }

    func testAnalysisResultBindsExactInputManifestDigest() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("opaque.bin")
        try Data("opaque evidence".utf8).write(to: source)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let orchestrator = InstallJobOrchestrator(repository: jobs)
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"), jobs: orchestrator)
            .accept([source], suggestedTargetBundleIdentifier: nil)
        let analysis = try await makeE1PackageAnalysisService(binaryCore: DefaultBinaryIntelligenceCore(), jobs: orchestrator)
            .analyze(intake)
        XCTAssertEqual(analysis.inputManifestDigest, intake.manifest.evidenceDigest)
        XCTAssertEqual(analysis.batchIdentifier, intake.manifest.batchIdentifier)
        XCTAssertEqual(analysis.installJobIdentifier, intake.manifest.installJobIdentifier)
    }

    func testE1EvidenceVerifierRejectsPersistedManifestTampering() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appendingPathComponent("payload.bin")
        try Data("evidence".utf8).write(to: source)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let intake = try await E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"),
            jobs: InstallJobOrchestrator(repository: jobs)).accept([source], suggestedTargetBundleIdentifier: nil)
        let manifestURL = intake.stagedDirectory.appendingPathComponent("input-manifest.plist")
        var bytes = try Data(contentsOf: manifestURL)
        bytes.append(0x00)
        try bytes.write(to: manifestURL)
        XCTAssertThrowsError(try E1InputEvidenceVerifier.verify(intake))
    }

    func testE1RejectsTopLevelAndNestedSymbolicLinks() async throws {
        let root = try makeRoot(); defer { try? FileManager.default.removeItem(at: root) }
        let target = root.appendingPathComponent("target.bin")
        try Data("target".utf8).write(to: target)
        let topLink = root.appendingPathComponent("top-link.bin")
        try FileManager.default.createSymbolicLink(at: topLink, withDestinationURL: target)
        let jobs = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("jobs.sqlite3"))
        let service = E1InputIntakeService(stagingRoot: root.appendingPathComponent("staging"), jobs: InstallJobOrchestrator(repository: jobs))
        do {
            _ = try await service.accept([topLink], suggestedTargetBundleIdentifier: nil)
            XCTFail("top-level symlink must be rejected")
        } catch { }

        let directory = root.appendingPathComponent("Bundle.app", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: directory.appendingPathComponent("escape"), withDestinationURL: target)
        do {
            _ = try await service.accept([directory], suggestedTargetBundleIdentifier: nil)
            XCTFail("nested symlink must be rejected")
        } catch { }
    }
}
