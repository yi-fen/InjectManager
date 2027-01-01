import XCTest
import Foundation
import CSQLite
@testable import InjectManager

final class E9RepositoryDevelopmentTests: XCTestCase {
    func testBrowsingKeepsCategoriesAndSearchScopedByRepositoryAndEnabledSources() {
        let first = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example/repo", isEnabled: true)
        let second = RepositoryRecord(name: "Beta", baseURL: "https://beta.example/repo", isEnabled: false)
        let alpha = package(repository: first, id: "com.example.tweak", section: "Tweaks", name: "Example Tweak")
        let alphaUncategorized = package(repository: first, id: "com.example.tool", section: nil, name: "Example Tool")
        let beta = package(repository: second, id: "com.example.tweak", section: "Utilities", name: "Example Tweak Beta")
        let browsing = RepositoryBrowsingService()

        let categories = browsing.categories(repositoryID: first.id, packages: [alpha, alphaUncategorized, beta])
        XCTAssertEqual(Set(categories.map(\.section)), Set(["Tweaks", "未分类"]))
        XCTAssertEqual(browsing.packages(repositoryID: first.id, section: "Tweaks", packages: [alpha, beta]).count, 1)

        let results = browsing.search(query: "com.example.tweak", repositories: [first, second], packages: [alpha, beta])
        XCTAssertEqual(results.count, 1)
        XCTAssertEqual(results.first?.repositoryID, first.id)
    }


    func testUnverifiedRemoteMetadataCannotBeBrowsedMatchedOrDownloaded() async throws {
        let source = RepositoryRecord(name: "Unverified", baseURL: "https://unverified.example", isEnabled: true)
        let record = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.untrusted", name: "Untrusted", version: "1.0", architecture: "arm64",
            section: "Tweaks", maintainer: nil, author: nil, description: nil, filename: "pool/untrusted.deb",
            size: 10, sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://unverified.example/pool/untrusted.deb")!, trust: .unknown)
        let browsing = RepositoryBrowsingService()
        XCTAssertTrue(browsing.categories(repositoryID: source.id, packages: [record]).isEmpty)
        XCTAssertTrue(browsing.search(query: "untrusted", repositories: [source], packages: [record]).isEmpty)
        let association = RepositoryLocalPackageStateService().association(for: record, dpkgPackages: [], inventoryIsComplete: true)
        guard case .needsAttention = association.status else { return XCTFail("Unverified remote metadata must not be matched") }
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Untrusted-Download-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: destination) }
        do {
            _ = try await RepositoryPackageDownloadService().download(record, to: destination)
            XCTFail("Unverified remote metadata must not be downloaded")
        } catch let error as RepositoryPackageDownloadError {
            XCTAssertEqual(error, .invalidMetadata)
        }
    }

    func testRemoteCatalogSearchDoesNotDependOnLocalInventory() {
        let source = RepositoryRecord(name: "Remote", baseURL: "https://remote.example", isEnabled: true)
        let remoteSoftware = package(repository: source, id: "com.example.tool", section: "Utilities", name: "Example Tool")
        let remotePlugin = package(repository: source, id: "com.example.tweak", section: "Tweaks", name: "Example Tweak")
        let browsing = RepositoryBrowsingService()

        // The browsing API accepts only remote repository/package inputs. Local DPKG,
        // Plugin, Component and App inventory are deliberately absent from this query.
        let results = browsing.search(query: "example", repositories: [source], packages: [remoteSoftware, remotePlugin])
        XCTAssertEqual(Set(results.map(\.packageIdentifier)), Set(["com.example.tool", "com.example.tweak"]))
        XCTAssertEqual(results.count, 2)
    }

    func testSearchUsesAllTokensScopeAndRelevanceWithoutMergingSources() {
        let alpha = RepositoryRecord(name: "Alpha Repo", baseURL: "https://alpha.example", isEnabled: true)
        let beta = RepositoryRecord(name: "Beta Repo", baseURL: "https://beta.example", isEnabled: true)
        let exact = package(repository: alpha, id: "com.example.widget", section: "Tweaks", name: "Widget")
        let duplicateFromOtherSource = package(repository: beta, id: "com.example.widget", section: "Tweaks", name: "Widget")
        let unrelated = package(repository: alpha, id: "com.example.other", section: "Utilities", name: "Other")
        let browsing = RepositoryBrowsingService()

        let results = browsing.search(query: "com.example widget", repositories: [alpha, beta],
                                      packages: [unrelated, duplicateFromOtherSource, exact])
        XCTAssertEqual(results.count, 2)
        XCTAssertEqual(Set(results.map(\.repositoryID)), Set([alpha.id, beta.id]))
        XCTAssertEqual(browsing.search(query: "com.example.widget", repositories: [alpha, beta],
                                       packages: [exact, duplicateFromOtherSource], scope: .packageIdentifier).count, 2)
        XCTAssertTrue(browsing.search(query: "Alpha", repositories: [alpha, beta],
                                      packages: [exact, duplicateFromOtherSource], scope: .source).allSatisfy { $0.repositoryID == alpha.id })
        XCTAssertTrue(browsing.search(query: "widget missing", repositories: [alpha, beta],
                                      packages: [exact, duplicateFromOtherSource]).isEmpty)
    }

    func testSQLiteCatalogMigratesBuild27RepositorySchemaWithoutDroppingRows() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Migration-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let databaseURL = directory.appendingPathComponent("legacy.sqlite3")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &db), SQLITE_OK)
        let createSQL = """
        CREATE TABLE e9_repositories(repository_id TEXT PRIMARY KEY,name TEXT NOT NULL,base_url TEXT NOT NULL,enabled INTEGER NOT NULL,trusted_keyring_path TEXT,last_refresh REAL,refresh_state TEXT NOT NULL,last_error TEXT);
        CREATE TABLE e9_repository_packages(repository_id TEXT NOT NULL,package_id TEXT NOT NULL,version TEXT NOT NULL,architecture TEXT NOT NULL,name TEXT,section TEXT,maintainer TEXT,author TEXT,description TEXT,filename TEXT NOT NULL,size INTEGER NOT NULL,sha256 TEXT NOT NULL,depends TEXT,homepage TEXT,source_url TEXT NOT NULL,PRIMARY KEY(repository_id,package_id,version,architecture));
        INSERT INTO e9_repositories(repository_id,name,base_url,enabled,trusted_keyring_path,last_refresh,refresh_state) VALUES('11111111-1111-1111-1111-111111111111','Legacy','https://legacy.example',1,'/tmp/legacy.gpg',123,'verified');
        INSERT INTO e9_repository_packages(repository_id,package_id,version,architecture,filename,size,sha256,source_url) VALUES('11111111-1111-1111-1111-111111111111','com.example.legacy','1','arm64','pool/a.deb',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','https://legacy.example/pool/a.deb');
        """
        XCTAssertEqual(sqlite3_exec(db, createSQL, nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)

        let repository = try SQLiteRepositoryCatalogRepository(databaseURL: databaseURL)
        let rows = try await repository.repositories()
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0].name, "Legacy")
        XCTAssertEqual(rows[0].distribution, "")
        XCTAssertEqual(rows[0].components, ["main"])
        XCTAssertEqual(rows[0].refreshState, "never")
        XCTAssertNil(rows[0].lastRefresh)
        let migratedPackages = try await repository.packages(repositoryID: rows[0].id)
        XCTAssertTrue(migratedPackages.isEmpty)
    }

    func testBuild34ComponentMigrationPreservesLegacyRemoteRowsAsUnknownComponent() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Component-Migration-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let databaseURL = directory.appendingPathComponent("legacy.sqlite3")
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(databaseURL.path, &db), SQLITE_OK)
        let sql = """
        CREATE TABLE e9_repositories(repository_id TEXT PRIMARY KEY,name TEXT NOT NULL,base_url TEXT NOT NULL,enabled INTEGER NOT NULL,trusted_keyring_path TEXT,last_refresh REAL,refresh_state TEXT NOT NULL,last_error TEXT);
        CREATE TABLE e9_repository_packages(repository_id TEXT NOT NULL,package_id TEXT NOT NULL,version TEXT NOT NULL,architecture TEXT NOT NULL,name TEXT,section TEXT,maintainer TEXT,author TEXT,description TEXT,filename TEXT NOT NULL,size INTEGER NOT NULL,sha256 TEXT NOT NULL,depends TEXT,homepage TEXT,source_url TEXT NOT NULL,PRIMARY KEY(repository_id,package_id,version,architecture));
        INSERT INTO e9_repositories(repository_id,name,base_url,enabled,refresh_state) VALUES('22222222-2222-2222-2222-222222222222','Legacy','https://legacy.example',1,'never');
        INSERT INTO e9_repository_packages(repository_id,package_id,version,architecture,filename,size,sha256,source_url) VALUES('22222222-2222-2222-2222-222222222222','com.example.keep','1.0','arm64','pool/keep.deb',10,'\(String(repeating: "d", count: 64))','https://legacy.example/pool/keep.deb');
        """
        XCTAssertEqual(sqlite3_exec(db, sql, nil, nil, nil), SQLITE_OK)
        sqlite3_close(db)

        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: databaseURL)
        let repositories = try await catalog.repositories()
        let repository = try XCTUnwrap(repositories.first)
        let rows = try await catalog.packages(repositoryID: repository.id)
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows.first?.packageIdentifier, "com.example.keep")
        XCTAssertEqual(rows.first?.component, "legacy-unknown")
    }

    func testSuiteReleaseSelectsArchitectureIndexForEveryConfiguredComponent() throws {
        let shaA = String(repeating: "a", count: 64)
        let shaB = String(repeating: "b", count: 64)
        let releaseText = """
        Origin: Test
        Suite: stable
        Architectures: iphoneos-arm64
        Components: main tweaks
        SHA256:
         \(shaA) 123 main/binary-arm64/Packages.xz
         \(shaB) 456 tweaks/binary-arm64/Packages.gz
        """
        let release = try RepositoryReleaseMetadataParser().parse(Data(releaseText.utf8), clearSigned: false)
        let indexes = try release.preferredPackagesIndexes(architecture: "iphoneos-arm64", distribution: "stable", components: ["main", "tweaks"])
        XCTAssertEqual(indexes.map(\.path), ["main/binary-arm64/Packages.xz", "tweaks/binary-arm64/Packages.gz"])
        XCTAssertEqual(indexes.map(\.component), ["main", "tweaks"])
    }

    func testSQLiteCatalogPersistsSuiteComponentsAndExtendedPackageMetadata() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Catalog-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("catalog.sqlite3")
        let repository = try SQLiteRepositoryCatalogRepository(databaseURL: databaseURL)
        let source = RepositoryRecord(name: "Test", baseURL: "https://repo.example", distribution: "stable", components: ["main", "tweaks"], trustedKeyFingerprint: String(repeating: "B", count: 40), verifiedReleaseFields: ["origin": "Example", "suite": "stable"], verifiedSignerFingerprint: String(repeating: "B", count: 40))
        try await repository.upsert(source)
        let item = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.plugin", name: "Example", version: "1.2.3", architecture: "iphoneos-arm64",
            section: "Tweaks", maintainer: "Maintainer", author: "Author", description: "Description",
            filename: "pool/example.deb", size: 1234, sha256: String(repeating: "c", count: 64),
            depends: "firmware (>= 15.0)", homepage: "https://example.com", icon: "https://example.com/icon.png",
            installedSize: 2048, sourceURL: URL(string: "https://repo.example/pool/example.deb")!, trust: .authenticated)
        try await repository.replacePackages(repositoryID: source.id, records: [item])

        let restoredSources = try await repository.repositories()
        let restoredSource = try XCTUnwrap(restoredSources.first)
        XCTAssertEqual(restoredSource.distribution, "stable")
        XCTAssertEqual(restoredSource.components, ["main", "tweaks"])
        XCTAssertEqual(restoredSource.trustedKeyFingerprint, String(repeating: "B", count: 40))
        XCTAssertEqual(restoredSource.verifiedReleaseFields?["origin"], "Example")
        XCTAssertEqual(restoredSource.verifiedReleaseFields?["suite"], "stable")
        XCTAssertEqual(restoredSource.verifiedSignerFingerprint, String(repeating: "B", count: 40))
        let restoredPackages = try await repository.packages(repositoryID: source.id)
        let restored = try XCTUnwrap(restoredPackages.first)
        XCTAssertEqual(restored.icon, item.icon)
        XCTAssertEqual(restored.installedSize, 2048)
        XCTAssertEqual(restored.sourceURL, item.sourceURL)
        XCTAssertEqual(restored.trust, .authenticated)
    }


    func testSuiteRefreshFetchesAndMergesEveryConfiguredComponentAfterSignatureAndHashChecks() async throws {
        let keyringURL = FileManager.default.temporaryDirectory.appendingPathComponent("e9-test-\(UUID().uuidString).gpg")
        try Data("fixture-keyring".utf8).write(to: keyringURL)
        defer { try? FileManager.default.removeItem(at: keyringURL) }
        let repository = RepositoryRecord(name: "Test", baseURL: "https://repo.example/apt", distribution: "stable", components: ["main", "tweaks"], trustedKeyringPath: keyringURL.path, trustedKeyFingerprint: String(repeating: "A", count: 40))
        let mainPackages = Data("""
        Package: com.example.main
        Version: 1.0
        Architecture: arm64
        Filename: pool/main.deb
        Size: 10
        SHA256: \(String(repeating: "1", count: 64))
        Section: Utilities
        """.utf8)
        let tweakPackages = Data("""
        Package: com.example.tweak
        Version: 2.0
        Architecture: arm64
        Filename: pool/tweak.deb
        Size: 11
        SHA256: \(String(repeating: "2", count: 64))
        Section: Tweaks
        """.utf8)
        let mainHash = SHA256Digest.hex(mainPackages)
        let tweakHash = SHA256Digest.hex(tweakPackages)
        let releasePayload = """
        Origin: Example
        Suite: stable
        Architectures: arm64
        Components: main tweaks
        SHA256:
         \(mainHash) \(mainPackages.count) main/binary-arm64/Packages
         \(tweakHash) \(tweakPackages.count) tweaks/binary-arm64/Packages
        """
        let inRelease = Data(("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + releasePayload + "\n-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n").utf8)
        let fetcher = E9FixtureFetcher(responses: [
            "https://repo.example/apt/dists/stable/InRelease": inRelease,
            "https://repo.example/apt/dists/stable/main/binary-arm64/by-hash/SHA256/\(mainHash)": mainPackages,
            "https://repo.example/apt/dists/stable/tweaks/binary-arm64/Packages": tweakPackages
        ])
        let service = RepositoryIndexRefreshService(fetcher: fetcher, verifier: E9FixtureVerifier())
        let result = try await service.refresh(repository, architecture: "arm64")
        XCTAssertEqual(Set(result.packages.map(\.packageIdentifier)), Set(["com.example.main", "com.example.tweak"]))
        XCTAssertTrue(result.packages.allSatisfy { $0.trust == .authenticated })
        XCTAssertEqual(result.indexPath, "main/binary-arm64/Packages;tweaks/binary-arm64/Packages")
    }

    func testRefreshRejectsSymlinkKeyringBeforeNetworkAccess() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("e9-keyring-link-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let real = directory.appendingPathComponent("real.gpg")
        let link = directory.appendingPathComponent("link.gpg")
        try Data("fixture-keyring".utf8).write(to: real)
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: real)
        let repository = RepositoryRecord(name: "Link", baseURL: "https://repo.example", trustedKeyringPath: link.path,
            trustedKeyFingerprint: String(repeating: "A", count: 40))
        let service = RepositoryIndexRefreshService(fetcher: E9FixtureFetcher(responses: [:]), verifier: E9FixtureVerifier())
        do {
            _ = try await service.refresh(repository)
            XCTFail("Symlink keyrings must be rejected")
        } catch let error as RepositoryRefreshError {
            XCTAssertEqual(error, .invalidKeyring)
        }
    }

    func testRefreshRejectsValidSignatureFromUnpinnedKeyringMember() async throws {
        let keyringURL = FileManager.default.temporaryDirectory.appendingPathComponent("e9-pin-test-\(UUID().uuidString).gpg")
        try Data("fixture-keyring".utf8).write(to: keyringURL)
        defer { try? FileManager.default.removeItem(at: keyringURL) }
        let repository = RepositoryRecord(name: "Pinned", baseURL: "https://repo.example/apt", distribution: "stable",
            components: ["main"], trustedKeyringPath: keyringURL.path, trustedKeyFingerprint: String(repeating: "B", count: 40))
        let payload = """
        Suite: stable
        Architectures: arm64
        Components: main
        SHA256:
         \(String(repeating: "1", count: 64)) 1 main/binary-arm64/Packages
        """
        let inRelease = Data(("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + payload + "\n-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n").utf8)
        let fetcher = E9FixtureFetcher(responses: ["https://repo.example/apt/dists/stable/InRelease": inRelease])
        let service = RepositoryIndexRefreshService(fetcher: fetcher, verifier: E9FixtureVerifier(fingerprint: String(repeating: "A", count: 40)))
        do {
            _ = try await service.refresh(repository, architecture: "arm64")
            XCTFail("A valid signature from a different key must not be accepted")
        } catch let error as RepositoryRefreshError {
            XCTAssertEqual(error, .invalidSignerFingerprint)
        }
    }

    func testPackagesParserRetainsIconAndInstalledSize() throws {
        let repository = RepositoryRecord(name: "Test", baseURL: "https://repo.example")
        let stanza = """
        Package: com.example.plugin
        Version: 1.0
        Architecture: iphoneos-arm64
        Filename: pool/example.deb
        Size: 10
        SHA256: \(String(repeating: "d", count: 64))
        Icon: https://repo.example/icon.png
        Installed-Size: 2048
        Description: Example package
        """
        let records = try RepositoryPackagesIndexParser().parse(Data(stanza.utf8), repository: repository)
        XCTAssertEqual(records.first?.icon, "https://repo.example/icon.png")
        XCTAssertEqual(records.first?.installedSize, 2048)
    }

    func testConfiguredComponentMissingIndexFailsInsteadOfReturningPartialSnapshot() throws {
        let hash = String(repeating: "a", count: 64)
        let text = """
        Suite: stable
        Architectures: arm64
        Components: main tweaks
        SHA256:
         \(hash) 100 main/binary-arm64/Packages
        """
        let release = try RepositoryReleaseMetadataParser().parse(Data(text.utf8), clearSigned: false)
        XCTAssertThrowsError(try release.preferredPackagesIndexes(architecture: "arm64", distribution: "stable", components: ["main", "tweaks"]))
    }

    func testTrustInvalidationAtomicallyRemovesOldSnapshotAndVerificationState() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-TrustReset-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: directory.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Trust", baseURL: "https://trust.example", trustedKeyringPath: "/tmp/key.gpg", lastRefresh: Date(),
            refreshState: "verified", keyringSHA256: String(repeating: "a", count: 64),
            verifiedReleaseSHA256: String(repeating: "b", count: 64), verifiedIndexPath: "main/Packages")
        try await catalog.upsert(source)
        try await catalog.replacePackages(repositoryID: source.id, records: [package(repository: source, id: "com.example.old", section: nil, name: "Old")])
        var reset = source; reset.keyringSHA256 = String(repeating: "c", count: 64); reset.lastRefresh = nil
        reset.refreshState = "never"; reset.lastError = nil; reset.verifiedReleaseSHA256 = nil; reset.verifiedIndexPath = nil
        try await catalog.invalidateTrust(repository: reset)
        let rows = try await catalog.repositories()
        let restored = try XCTUnwrap(rows.first)
        XCTAssertNil(restored.lastRefresh)
        XCTAssertEqual(restored.refreshState, "never")
        XCTAssertNil(restored.verifiedReleaseSHA256)
        XCTAssertNil(restored.verifiedReleaseFields)
        let remaining = try await catalog.packages(repositoryID: source.id)
        XCTAssertTrue(remaining.isEmpty)
    }

    func testVerifiedRefreshCommitsSnapshotAndTrustMetadataTogether() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Atomic-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: directory.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Atomic", baseURL: "https://atomic.example", trustedKeyFingerprint: String(repeating: "B", count: 40), refreshState: "verified")
        try await catalog.upsert(source)
        let item = package(repository: source, id: "com.example.atomic", section: "Utilities", name: "Atomic")
        var committed = source
        committed.refreshState = "verified"
        committed.lastRefresh = Date(timeIntervalSince1970: 1234)
        committed.keyringSHA256 = String(repeating: "b", count: 64)
        committed.verifiedReleaseSHA256 = String(repeating: "c", count: 64)
        committed.verifiedIndexPath = "main/binary-arm64/Packages"
        committed.verifiedReleaseFields = ["origin": "Atomic Repository", "suite": "stable", "valid-until": "Mon, 29 Dec 2026 00:00:00 UTC"]
        committed.verifiedSignerFingerprint = String(repeating: "B", count: 40)
        let generation = try await catalog.beginRefresh(repositoryID: source.id)
        try await catalog.commitVerifiedRefresh(repository: committed, records: [item], expectedGeneration: generation)
        let restoredRows = try await catalog.repositories()
        let restored = try XCTUnwrap(restoredRows.first)
        XCTAssertEqual(restored.keyringSHA256, committed.keyringSHA256)
        XCTAssertEqual(restored.verifiedReleaseSHA256, committed.verifiedReleaseSHA256)
        XCTAssertEqual(restored.verifiedIndexPath, committed.verifiedIndexPath)
        XCTAssertEqual(restored.verifiedReleaseFields, committed.verifiedReleaseFields)
        XCTAssertEqual(restored.verifiedSignerFingerprint, committed.verifiedSignerFingerprint)
        let restoredPackages = try await catalog.packages(repositoryID: source.id)
        XCTAssertEqual(restoredPackages.count, 1)
    }

    func testRefreshGenerationRejectsOlderConcurrentRefreshAndPreservesCommittedSnapshot() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-RefreshGeneration-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: directory.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Generation", baseURL: "https://generation.example")
        try await catalog.upsert(source)
        let oldToken = try await catalog.beginRefresh(repositoryID: source.id)
        let newToken = try await catalog.beginRefresh(repositoryID: source.id)
        XCTAssertGreaterThan(newToken, oldToken)
        let stalePackage = package(repository: source, id: "com.example.stale", section: nil, name: "Stale")
        var committed = source; committed.refreshState = "verified"; committed.lastRefresh = Date()
        do {
            try await catalog.commitVerifiedRefresh(repository: committed, records: [stalePackage], expectedGeneration: oldToken)
            XCTFail("旧刷新任务不应覆盖新任务")
        } catch let error as RepositoryCatalogPersistenceError {
            XCTAssertEqual(error, .staleRefresh)
        }
        let afterStale = try await catalog.packages(repositoryID: source.id)
        XCTAssertTrue(afterStale.isEmpty)
        let currentPackage = package(repository: source, id: "com.example.current", section: nil, name: "Current", trust: .unknown)
        do {
            try await catalog.commitVerifiedRefresh(repository: committed, records: [currentPackage], expectedGeneration: newToken)
            XCTFail("Current refresh without pinned signature evidence must not publish")
        } catch let error as RepositoryCatalogPersistenceError {
            XCTAssertEqual(error, .invalidVerificationEvidence)
        }
        let afterCurrent = try await catalog.packages(repositoryID: source.id)
        XCTAssertTrue(afterCurrent.isEmpty)
    }

    func testInterruptedRefreshIsRecoveredAsInterruptedAfterCatalogReopen() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-RefreshRecovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let databaseURL = directory.appendingPathComponent("catalog.sqlite3")
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: databaseURL)
        let source = RepositoryRecord(name: "Recovery", baseURL: "https://recovery.example")
        try await catalog.upsert(source)
        _ = try await catalog.beginRefresh(repositoryID: source.id)
        let reopened = try SQLiteRepositoryCatalogRepository(databaseURL: databaseURL)
        let reopenedRows = try await reopened.repositories()
        let restored = try XCTUnwrap(reopenedRows.first)
        XCTAssertEqual(restored.refreshState, "interrupted")
        XCTAssertNotNil(restored.lastError)
    }

    func testRepositoryMutationSupersedesInFlightRefresh() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-RefreshMutation-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: directory.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Mutation", baseURL: "https://mutation.example")
        try await catalog.upsert(source)
        let token = try await catalog.beginRefresh(repositoryID: source.id)
        var edited = source; edited.baseURL = "https://new-mutation.example"
        try await catalog.upsert(edited)
        let item = package(repository: source, id: "com.example.old-config", section: nil, name: "Old")
        do {
            try await catalog.commitVerifiedRefresh(repository: source, records: [item], expectedGeneration: token)
            XCTFail("配置修改后旧刷新不得提交")
        } catch let error as RepositoryCatalogPersistenceError {
            XCTAssertEqual(error, .staleRefresh)
        }
        let afterMutation = try await catalog.packages(repositoryID: source.id)
        XCTAssertTrue(afterMutation.isEmpty)
    }

    func testLocalAssociationUsesExactPackageIdentityArchitectureAndDebianVersion() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.tweak", section: "Tweaks", name: "Example")
        let local = InventoryDPKGPackage(packageIdentifier: "com.example.tweak", displayName: "Example", version: "0:0.9-2",
            architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            packageDatabaseRoot: "/var/lib/dpkg")
        let plugin = InventoryPlugin(identifier: "dpkg:plugin", displayName: "Example", packageIdentifier: "com.example.tweak",
            version: "0:0.9-2", architecture: "iphoneos-arm64", packageStatus: "install ok installed",
            ownership: .packageManager, packageKind: .dpkgPackage, components: [],
            associatedBundleIdentifiers: ["com.example.app"], isVerified: true)
        let association = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [local],
            localPlugins: [plugin], inventoryIsComplete: true)
        XCTAssertEqual(association.status, .updateAvailable(owner: .dpkgPackage, installedVersion: "0:0.9-2", remoteVersion: "1.0"))
        XCTAssertEqual(association.matchedPluginIdentifiers, [plugin.identifier])
        XCTAssertEqual(association.associatedBundleIdentifiers, ["com.example.app"])
    }

    func testLocalAssociationHonorsArchitectureAllAndDoesNotClaimManagedPackages() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.tool", section: nil, name: "Tool")
        let service = RepositoryLocalPackageStateService()
        let unavailable = service.association(for: remote, dpkgPackages: [], inventoryIsComplete: false)
        XCTAssertEqual(unavailable.status, .inventoryUnavailable)

        let allRemote = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.tool", name: "Tool", version: "1.0", architecture: "all",
            section: nil, maintainer: nil, author: nil, description: nil, filename: "pool/tool.deb", size: 1,
            sha256: String(repeating: "a", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://alpha.example/pool/tool.deb")!, trust: .authenticated)
        let local = InventoryDPKGPackage(packageIdentifier: "com.example.tool", displayName: "Tool", version: "1.0",
            architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            packageDatabaseRoot: "/var/lib/dpkg")
        let result = service.association(for: allRemote, dpkgPackages: [local], inventoryIsComplete: true)
        XCTAssertEqual(result.status, .installed(owner: .dpkgPackage, installedVersion: "1.0", rawStatus: "install ok installed"))
    }

    func testLocalAssociationPreservesDPKGHoldAndDoesNotAdvertiseExecutableUpdate() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.held", section: nil, name: "Held")
        let local = InventoryDPKGPackage(packageIdentifier: "com.example.held", displayName: "Held", version: "0.9",
            architecture: "iphoneos-arm64", status: "hold ok installed", currentState: .installed,
            desiredAction: .hold, errorFlag: .ok, packageDatabaseRoot: "/var/lib/dpkg")
        let association = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [local], inventoryIsComplete: true)
        XCTAssertEqual(association.status, .updateHeld(installedVersion: "0.9", remoteVersion: "1.0"))
    }

    func testLocalAssociationRejectsArchitectureMismatchAndAmbiguousOwnership() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.multi", section: nil, name: "Multi")
        func local(_ root: String, _ architecture: String) -> InventoryDPKGPackage {
            InventoryDPKGPackage(packageIdentifier: "com.example.multi", displayName: "Multi", version: "1.0",
                architecture: architecture, status: "install ok installed", currentState: .installed, packageDatabaseRoot: root)
        }
        let service = RepositoryLocalPackageStateService()
        XCTAssertEqual(service.association(for: remote, dpkgPackages: [local("/var/lib/dpkg", "iphoneos-armv7")], inventoryIsComplete: true).status,
                       .architectureMismatch(localArchitectures: ["iphoneos-armv7"]))
        XCTAssertEqual(service.association(for: remote, dpkgPackages: [local("/var/lib/dpkg", "all"), local("/Library/dpkg", "iphoneos-arm64")], inventoryIsComplete: true).status,
                       .ambiguous(matchCount: 2))
    }

    func testSamePackageFromDifferentRepositoriesRetainsIndependentLocalAssociationIdentity() {
        let first = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let second = RepositoryRecord(name: "Beta", baseURL: "https://beta.example")
        let a = package(repository: first, id: "com.example.same", section: nil, name: "Same")
        let b = package(repository: second, id: "com.example.same", section: nil, name: "Same")
        let local = InventoryDPKGPackage(packageIdentifier: "com.example.same", displayName: "Same", version: "1.0",
            architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            packageDatabaseRoot: "/var/lib/dpkg")
        let service = RepositoryLocalPackageStateService()
        let firstAssociation = service.association(for: a, dpkgPackages: [local], inventoryIsComplete: true)
        let secondAssociation = service.association(for: b, dpkgPackages: [local], inventoryIsComplete: true)
        XCTAssertNotEqual(firstAssociation.repositoryID, secondAssociation.repositoryID)
        XCTAssertEqual(firstAssociation.packageIdentifier, secondAssociation.packageIdentifier)
    }

    func testDetailAssociationIncludesReceiptBackedManagedPluginComponentsAndApps() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.managed-tweak", section: "Tweaks", name: "Managed Tweak")
        let managedID = "im.managed.receipt-backed"
        let identity = ManagedPluginIdentityDescriptor(pluginIdentifier: "managed:plugin-1", displayName: "Managed Tweak",
            debianPackageIdentifier: "com.example.managed-tweak", source: .init(kind: .localImport,
                originalFileName: "com.example.managed-tweak.deb", debianPackageIdentifier: "com.example.managed-tweak",
                debianVersion: "0.9", debianArchitecture: "iphoneos-arm64"),
            versionEvidence: [.init(value: "0.9", kind: .debianPackageVersion, origin: .debianControl)])
        let managed = ManagedPackageRecord(managedPackageIdentifier: managedID, displayName: "Managed Tweak", version: "0.9",
            architecture: "iphoneos-arm64", inputFormat: .dylib, manifestIdentifier: "manifest-1", receiptIdentifier: "receipt-1",
            pluginIdentifiers: ["managed:plugin-1"], pluginIdentityDescriptors: [identity], state: .installed)
        let plugin = InventoryPlugin(identifier: "managed:plugin-1", displayName: "Managed Tweak",
            packageIdentifier: "com.example.managed-tweak", managedPackageIdentifier: managedID, version: "0.9",
            architecture: "iphoneos-arm64", ownership: .injectManager, packageKind: .managedPackage,
            components: [InventoryComponent(name: "Tweak.dylib", kind: "dylib", path: "/Library/InjectManager/Tweak.dylib")],
            associatedBundleIdentifiers: ["com.example.app"], isVerified: true,
            extendedAssociatedBundleIdentifiers: ["com.example.extra"])
        let association = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [],
            managedPackages: [managed], localPlugins: [plugin], inventoryIsComplete: false)
        XCTAssertEqual(association.status, .installed(owner: .managedPackage, installedVersion: "0.9",
            rawStatus: "managed; remote association is read-only because original repository identity is absent or different"))
        XCTAssertEqual(association.managedPackageIdentifiers, [managedID])
        XCTAssertEqual(association.matchedPluginIdentifiers, [plugin.identifier])
        XCTAssertEqual(association.componentPaths, ["/Library/InjectManager/Tweak.dylib"])
        XCTAssertEqual(Set(association.applicationIdentifiers), ["com.example.app", "com.example.extra"])
    }

    func testRepositoryBackedManagedPackageShowsUpdateOnlyForItsOriginalRepository() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "com.example.remote-managed", section: "Tweaks", name: "Remote Managed")
        let identity = ManagedPluginIdentityDescriptor(pluginIdentifier: "managed:remote-1", displayName: "Remote Managed",
            debianPackageIdentifier: "com.example.remote-managed", architecture: "iphoneos-arm64",
            source: .init(kind: .repositoryDownload, debianPackageIdentifier: "com.example.remote-managed",
                debianVersion: "0.9", debianArchitecture: "iphoneos-arm64",
                repositoryIdentifier: source.id.uuidString, repositoryComponent: "", repositoryTrust: .authenticated),
            versionEvidence: [.init(value: "0.9", kind: .debianPackageVersion, origin: .repositoryPackagesIndex)])
        let managedID = "im.managed.remote-managed"
        let managed = ManagedPackageRecord(managedPackageIdentifier: managedID, displayName: "Remote Managed", version: "0.9",
            architecture: "iphoneos-arm64", inputFormat: .convertedPluginDEBFallback,
            manifestIdentifier: "manifest-r", receiptIdentifier: "receipt-r",
            pluginIdentifiers: ["managed:remote-1"], pluginIdentityDescriptors: [identity], state: .installed)
        let plugin = InventoryPlugin(identifier: "managed:remote-1", displayName: "Remote Managed",
            packageIdentifier: "com.example.remote-managed", managedPackageIdentifier: managedID, version: "0.9",
            architecture: "iphoneos-arm64", ownership: .injectManager, packageKind: .managedPackage,
            components: [], isVerified: true)
        let status = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [],
            managedPackages: [managed], localPlugins: [plugin], inventoryIsComplete: true).status
        XCTAssertEqual(status, .updateAvailable(owner: .managedPackage, installedVersion: "0.9", remoteVersion: remote.version))

        let otherSource = RepositoryRecord(name: "Beta", baseURL: "https://beta.example")
        let otherRemote = package(repository: otherSource, id: "com.example.remote-managed", section: "Tweaks", name: "Remote Managed")
        let otherStatus = RepositoryLocalPackageStateService().association(for: otherRemote, dpkgPackages: [],
            managedPackages: [managed], localPlugins: [plugin], inventoryIsComplete: true).status
        XCTAssertEqual(otherStatus, .installed(owner: .managedPackage, installedVersion: "0.9",
            rawStatus: "managed; remote association is read-only because original repository identity is absent or different"))
        let modified = ManagedPackageRecord(managedPackageIdentifier: managedID, displayName: "Remote Managed", version: "0.9",
            architecture: "iphoneos-arm64", inputFormat: .convertedPluginDEBFallback,
            manifestIdentifier: "manifest-r", receiptIdentifier: "receipt-r",
            pluginIdentifiers: ["managed:remote-1"], pluginIdentityDescriptors: [identity], state: .modified)
        let modifiedStatus = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [],
            managedPackages: [modified], localPlugins: [plugin], inventoryIsComplete: true).status
        guard case .needsAttention = modifiedStatus else { return XCTFail("Modified Managed Package must not advertise a remote update") }
    }

    func testManagedPackageIDAloneNeverMatchesRemoteDebianPackageID() {
        let source = RepositoryRecord(name: "Alpha", baseURL: "https://alpha.example")
        let remote = package(repository: source, id: "im.managed.not-a-debian-id", section: nil, name: "Managed")
        let managedID = "im.managed.not-a-debian-id"
        let managed = ManagedPackageRecord(managedPackageIdentifier: managedID, displayName: "Managed", version: "1.0",
            inputFormat: .dylib, manifestIdentifier: "manifest-2", receiptIdentifier: "receipt-2",
            pluginIdentifiers: ["managed:plugin-2"], state: .installed)
        let plugin = InventoryPlugin(identifier: "managed:plugin-2", displayName: "Managed",
            managedPackageIdentifier: managedID, version: "1.0", ownership: .injectManager,
            packageKind: .managedPackage, components: [], isVerified: true)
        let association = RepositoryLocalPackageStateService().association(for: remote, dpkgPackages: [],
            managedPackages: [managed], localPlugins: [plugin], inventoryIsComplete: true)
        XCTAssertEqual(association.status, .notInstalled)
        XCTAssertTrue(association.matchedPluginIdentifiers.isEmpty)
    }

    func testDPKGPackageScannerReadsAllInstalledPackagesIncludingNonPlugins() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("DPKG-Status-Scanner-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let database = root.appendingPathComponent("var/lib/dpkg", isDirectory: true)
        try FileManager.default.createDirectory(at: database, withIntermediateDirectories: true)
        let status = """
        Package: com.example.system
        Status: install ok installed
        Priority: optional
        Section: Utilities
        Installed-Size: 120
        Architecture: iphoneos-arm64
        Version: 2:1.4~rc1-3
        Maintainer: System Maintainer <system@example.invalid>
        Description: System utility package
         Extended description line.
        Homepage: https://example.invalid

        Package: com.example.partial
        Status: install reinstreq half-configured
        Architecture: iphoneos-arm64
        Version: 1.0

        """
        try Data(status.utf8).write(to: database.appendingPathComponent("status"))
        let environment = DeviceEnvironmentSnapshot(environment: .rootless, jailbreakRoot: root.path,
            osVersion: "test", architecture: "iphoneos-arm64", evidence: [])
        let report = try await DpkgPackageInventoryScanner().scan(environment: environment)
        XCTAssertTrue(report.metadata.isAuthoritative)
        XCTAssertEqual(report.packages.count, 2)
        let installed = try XCTUnwrap(report.packages.first { $0.packageIdentifier == "com.example.system" })
        XCTAssertEqual(installed.currentState, .installed)
        XCTAssertEqual(installed.version, "2:1.4~rc1-3")
        XCTAssertTrue(installed.description?.contains("Extended description line.") == true)
        let partial = try XCTUnwrap(report.packages.first { $0.packageIdentifier == "com.example.partial" })
        XCTAssertEqual(partial.errorFlag, .reinstallRequired)
        XCTAssertEqual(partial.currentState, .halfConfigured)
    }

    func testSQLitePersistsCompleteDPKGPackageInventoryAndScanMetadata() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("E8-DPKG-Packages-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let repository = try SQLiteInventoryRepository(databaseURL: root.appendingPathComponent("inventory.sqlite3"))
        let package = InventoryDPKGPackage(packageIdentifier: "com.example.system", displayName: "System Utility", version: "2.0",
            architecture: "iphoneos-arm64", status: "install ok installed", currentState: .installed,
            section: "Utilities", essential: false, maintainer: "Maintainer", description: "All local package inventory",
            packageDatabaseRoot: "/var/lib/dpkg")
        let metadata = InventoryScanMetadata(scanID: "dpkg-test", source: "fixture", isAuthoritative: true, isComplete: true)
        try await repository.replaceDPKGPackages([package], metadata: metadata)
        let storedPackages = try await repository.dpkgPackages()
        let storedMetadata = try await repository.dpkgPackageScanMetadata()
        XCTAssertEqual(storedPackages, [package])
        XCTAssertEqual(storedMetadata?.scanID, "dpkg-test")
    }

    func testRemotePackageIdentityRetainsComponentProvenance() async throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("E9-Component-Identity-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let catalog = try SQLiteRepositoryCatalogRepository(databaseURL: directory.appendingPathComponent("catalog.sqlite3"))
        let source = RepositoryRecord(name: "Multi Component", baseURL: "https://repo.example", distribution: "stable", components: ["main", "tweaks"])
        try await catalog.upsert(source)
        let main = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.shared", name: "Shared", version: "1.0", architecture: "arm64",
            component: "main", section: "utils", maintainer: nil, author: nil, description: nil,
            filename: "pool/main/shared.deb", size: 10, sha256: String(repeating: "a", count: 64),
            depends: nil, homepage: nil, sourceURL: URL(string: "https://repo.example/pool/main/shared.deb")!)
        let tweaks = RepositoryPackageRecord(repositoryID: source.id, repositoryName: source.name,
            packageIdentifier: "com.example.shared", name: "Shared Tweak", version: "1.0", architecture: "arm64",
            component: "tweaks", section: "tweaks", maintainer: nil, author: nil, description: nil,
            filename: "pool/tweaks/shared.deb", size: 11, sha256: String(repeating: "b", count: 64),
            depends: nil, homepage: nil, sourceURL: URL(string: "https://repo.example/pool/tweaks/shared.deb")!)
        try await catalog.replacePackages(repositoryID: source.id, records: [main, tweaks])
        let stored = try await catalog.packages(repositoryID: source.id)
        XCTAssertEqual(stored.count, 2)
        XCTAssertEqual(Set(stored.map(\.component)), Set(["main", "tweaks"]))
        XCTAssertEqual(Set(stored.map(\.id)).count, 2)
    }

    func testPackagesParserCarriesVerifiedComponentIntoRemoteRecord() throws {
        let source = RepositoryRecord(name: "Parser", baseURL: "https://repo.example", distribution: "stable")
        let stanza = """
        Package: com.example.plugin
        Version: 1.0
        Architecture: arm64
        Filename: pool/plugin.deb
        Size: 12
        SHA256: \(String(repeating: "c", count: 64))
        """
        let records = try RepositoryPackagesIndexParser().parse(Data(stanza.utf8), repository: source, component: "tweaks")
        XCTAssertEqual(records.first?.component, "tweaks")
    }

    private func package(repository: RepositoryRecord, id: String, section: String?, name: String, trust: RepositoryPackageTrust = .authenticated) -> RepositoryPackageRecord {
        RepositoryPackageRecord(repositoryID: repository.id, repositoryName: repository.name,
            packageIdentifier: id, name: name, version: "1.0", architecture: "iphoneos-arm64",
            section: section, maintainer: nil, author: nil, description: nil, filename: "pool/package.deb",
            size: 10, sha256: String(repeating: "e", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "\(repository.baseURL)/pool/package.deb")!, trust: trust)
    }
}

private actor E9FixtureFetcher: RepositoryDataFetching {
    private let responses: [String: Data]
    init(responses: [String: Data]) { self.responses = responses }
    func fetch(_ url: URL, maximumBytes: Int) async throws -> Data {
        guard let data = responses[url.absoluteString] else { throw RepositoryRefreshError.responseStatus(404) }
        guard data.count <= maximumBytes else { throw RepositoryRefreshError.responseTooLarge }
        return data
    }
}

private struct E9FixtureVerifier: RepositorySignatureVerifying {
    let fingerprint: String
    init(fingerprint: String = String(repeating: "A", count: 40)) { self.fingerprint = fingerprint }
    func verify(inRelease: Data, keyringURL: URL) throws -> String { fingerprint }
}

#if os(Linux)
final class E9RepositoryOpenPGPVerificationTests: XCTestCase {
    func testProductionGPGVAdapterVerifiesInlineAndDetachedReleaseSignatures() throws {
        let gpg = URL(fileURLWithPath: "/usr/bin/gpg")
        let gpgv = URL(fileURLWithPath: "/usr/bin/gpgv")
        guard FileManager.default.isExecutableFile(atPath: gpg.path), FileManager.default.isExecutableFile(atPath: gpgv.path) else {
            throw XCTSkip("gpg/gpgv unavailable")
        }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("E9-GPGV-\(UUID().uuidString)", isDirectory: true)
        let home = root.appendingPathComponent("gnupg", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }

        func run(_ executable: URL, _ arguments: [String]) throws -> Data {
            let process = Process(); process.executableURL = executable; process.arguments = arguments
            process.environment = ProcessInfo.processInfo.environment.merging(["GNUPGHOME": home.path]) { _, new in new }
            let output = Pipe(); process.standardOutput = output; process.standardError = Pipe()
            try process.run()
            let data = output.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard process.terminationStatus == 0 else {
                throw NSError(domain: "E9GPGTest", code: Int(process.terminationStatus))
            }
            return data
        }

        _ = try run(gpg, ["--batch", "--pinentry-mode", "loopback", "--passphrase", "", "--quick-generate-key",
                          "InjectManager E9 Test <e9-test@example.invalid>", "rsa2048", "sign", "0"])
        let keyring = root.appendingPathComponent("trusted.gpg")
        try run(gpg, ["--batch", "--export", "e9-test@example.invalid"]).write(to: keyring)
        let release = root.appendingPathComponent("Release")
        try Data("Origin: InjectManager E9 Test\nSuite: stable\nSHA256:\n abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd 12 Packages\n".utf8).write(to: release)
        let inRelease = root.appendingPathComponent("InRelease")
        _ = try run(gpg, ["--batch", "--yes", "--clearsign", "--output", inRelease.path, release.path])
        let verifier = GPGVRepositorySignatureVerifier(executableURL: gpgv)
        let inlineFingerprint = try verifier.verify(inRelease: Data(contentsOf: inRelease), keyringURL: keyring)
        XCTAssertTrue(inlineFingerprint.range(of: "^(?:[A-F0-9]{40}|[A-F0-9]{64})$", options: .regularExpression) != nil)

        let detached = root.appendingPathComponent("Release.gpg")
        _ = try run(gpg, ["--batch", "--yes", "--detach-sign", "--output", detached.path, release.path])
        let detachedFingerprint = try verifier.verifyDetached(release: Data(contentsOf: release), signature: Data(contentsOf: detached), keyringURL: keyring)
        XCTAssertEqual(detachedFingerprint, inlineFingerprint)

        try Data("Origin: tampered\n".utf8).write(to: release)
        XCTAssertThrowsError(try verifier.verifyDetached(release: Data(contentsOf: release), signature: Data(contentsOf: detached), keyringURL: keyring))
    }
}
#endif
