import XCTest
@testable import InjectManager

final class Build111Persona99ExecutionEntryAuditTests: XCTestCase {
    func testDPKGSnapshotStagingIsOutsideProtectedDatabaseRoot() {
        let temporary = URL(fileURLWithPath: "/var/mobile/Containers/Data/Application/TEST/tmp", isDirectory: true)
        let databaseRoots = ["/var/lib/dpkg", "/var/jb/var/lib/dpkg", "/Library/dpkg"]
        let staging = Persona99DPKGPackageManagerAdapter.stagingDirectory(temporaryDirectory: temporary)
        XCTAssertEqual(staging.path, temporary.appendingPathComponent("InjectManager-DPKG-Staging", isDirectory: true).standardizedFileURL.path)
        for databaseRoot in databaseRoots {
            XCTAssertFalse(staging.path == databaseRoot || staging.path.hasPrefix(databaseRoot + "/"),
                "DEB staging must not require the app uid to write into a protected DPKG database")
        }
    }

    func testDPKGQueryParserKeepsUnknownAndPartialStatesNonAuthoritative() {
        let package = "org.example.build111"
        XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput("ii \t1.2.3", packageIdentifier: package).state, .installed)
        XCTAssertEqual(DPKGQueryStatusParser.parseSuccessfulOutput("iU \t1.2.3", packageIdentifier: package).state, .pendingReconciliation)
        XCTAssertEqual(DPKGQueryStatusParser.parseNoRecordExit(status: 2, output: "database is locked", packageIdentifier: package).state, .pendingReconciliation)
        XCTAssertEqual(DPKGQueryStatusParser.parseNoRecordExit(status: 1, output: "dpkg-query: no packages found matching org.example.build111", packageIdentifier: package).state, .notInstalled)
    }

    func testDPKGStagingDirectoryIsStableAndDedicated() {
        let temporary = URL(fileURLWithPath: "/tmp/im-build111", isDirectory: true)
        let first = Persona99DPKGPackageManagerAdapter.stagingDirectory(temporaryDirectory: temporary)
        let second = Persona99DPKGPackageManagerAdapter.stagingDirectory(temporaryDirectory: temporary)
        XCTAssertEqual(first, second)
        XCTAssertEqual(first.lastPathComponent, "InjectManager-DPKG-Staging")
    }
}
