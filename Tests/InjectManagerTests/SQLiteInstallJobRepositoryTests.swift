import XCTest
@testable import InjectManager

final class SQLiteInstallJobRepositoryTests: XCTestCase {
    func testInstallJobPersistsAcrossRepositoryInstances() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let databaseURL = root.appendingPathComponent("InjectManager.sqlite3")
        let first = try SQLiteInstallJobRepository(databaseURL: databaseURL)
        var job = InstallJob(operation: .importPackage)
        try await first.insert(job)
        job = try InstallJobReducer.reduce(job, event: .inputIdentified)
        try await first.update(job, expectedRevision: 0)

        let second = try SQLiteInstallJobRepository(databaseURL: databaseURL)
        let restored = try await second.find(id: job.id)
        XCTAssertEqual(restored?.state, .inputIdentified)
        XCTAssertEqual(restored?.revision, 1)
        let unfinished = try await second.unfinishedJobs()
        XCTAssertEqual(unfinished.count, 1)
    }
    func testRecentJobsReturnsCompletedAndUnfinishedJobsInNewestFirstOrder() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInstallJobRepository(databaseURL: root.appendingPathComponent("history.sqlite3"))
        let older = InstallJob(operation: .install, now: Date(timeIntervalSince1970: 100))
        var newer = InstallJob(operation: .uninstall, now: Date(timeIntervalSince1970: 200))
        try await repository.insert(older); try await repository.insert(newer)
        newer = try InstallJobReducer.reduce(newer, event: .inputIdentified)
        try await repository.update(newer, expectedRevision: 0)
        let history = try await repository.recentJobs(limit: 10)
        XCTAssertEqual(history.map(\.id), [newer.id, older.id])
        XCTAssertEqual(history.map(\.state), [.inputIdentified, .accepted])
    }

}
