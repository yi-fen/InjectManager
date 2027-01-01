import XCTest
@testable import InjectManager

final class Build61ManagedRepositoryUpdateTests: XCTestCase {
    private let repositoryID = UUID(uuidString: "11111111-2222-3333-4444-555555555555")!

    private func managedPackage(sourceKind: ManagedPluginSourceKind = .repositoryDownload,
                                repositoryTrust: ManagedPluginRepositoryTrust = .authenticated,
                                repositoryID: String? = nil,
                                packageID: String = "com.example.tweak",
                                architecture: String = "iphoneos-arm64",
                                version: String = "1.0-1",
                                includeIndexEvidence: Bool = true) -> ManagedPackageRecord {
        let source = ManagedPluginSourceProvenance(kind: sourceKind,
            originalFileName: "tweak.deb", originalInputSHA256: String(repeating: "a", count: 64),
            debianPackageIdentifier: packageID, debianVersion: version, debianArchitecture: architecture,
            repositoryIdentifier: repositoryID ?? self.repositoryID.uuidString,
            repositoryName: "Example", repositoryComponent: "main", packageFilename: "pool/tweak.deb",
            downloadURL: "https://repo.example/pool/tweak.deb", repositoryTrust: repositoryTrust)
        let evidence = includeIndexEvidence ? [ManagedPluginVersionEvidence(value: version,
            kind: .debianPackageVersion, origin: .repositoryPackagesIndex)] : []
        let descriptor = ManagedPluginIdentityDescriptor(pluginIdentifier: "im.plugin.example",
            displayName: "Example Tweak", debianPackageIdentifier: packageID,
            architecture: architecture, source: source, versionEvidence: evidence)
        return ManagedPackageRecord(managedPackageIdentifier: "im.managed.example", displayName: "Example Tweak",
            version: version, architecture: architecture, inputFormat: .convertedPluginDEBFallback,
            manifestIdentifier: "manifest-1", receiptIdentifier: "receipt-1",
            pluginIdentifiers: ["im.plugin.example"], pluginIdentityDescriptors: [descriptor])
    }

    private func candidate(version: String = "1.0-2", repositoryID: UUID? = nil,
                           packageID: String = "com.example.tweak", architecture: String = "iphoneos-arm64",
                           trust: RepositoryPackageTrust = .authenticated) -> RepositoryPackageRecord {
        RepositoryPackageRecord(repositoryID: repositoryID ?? self.repositoryID, repositoryName: "Example",
            packageIdentifier: packageID, name: "Example Tweak", version: version, architecture: architecture,
            component: "main", section: "Tweaks", maintainer: nil, author: nil, description: nil,
            filename: "pool/tweak.deb", size: 4096, sha256: String(repeating: "b", count: 64),
            depends: nil, homepage: nil, sourceURL: URL(string: "https://repo.example/pool/tweak.deb")!, trust: trust)
    }

    func testExactRepositoryPackageAndNewerDebianVersionAreEligible() throws {
        let package = managedPackage()
        let identity = try ManagedRepositoryUpdateEligibility.validate(package: package, candidate: candidate())
        XCTAssertEqual(identity.pluginIdentifier, "im.plugin.example")
    }

    func testSameOrOlderDebianVersionIsNotAnUpdate() {
        let package = managedPackage()
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(version: "1.0-1"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .candidateNotNewer) }
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(version: "1.0-0"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .candidateNotNewer) }
    }

    func testRepositoryPackageIdentityMustMatchExactly() {
        let package = managedPackage()
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(repositoryID: UUID()))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositoryIdentityMismatch) }
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(packageID: "com.example.other"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositoryIdentityMismatch) }
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(architecture: "iphoneos-arm"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositoryIdentityMismatch) }
    }

    func testRepositoryComponentMustMatchOriginalSource() {
        let package = managedPackage()
        let wrongComponent = RepositoryPackageRecord(repositoryID: repositoryID, repositoryName: "Example",
            packageIdentifier: "com.example.tweak", name: "Example Tweak", version: "1.0-2",
            architecture: "iphoneos-arm64", component: "extras", section: "Tweaks", maintainer: nil,
            author: nil, description: nil, filename: "pool/tweak.deb", size: 4096,
            sha256: String(repeating: "b", count: 64), depends: nil, homepage: nil,
            sourceURL: URL(string: "https://repo.example/pool/tweak.deb")!, trust: .authenticated)
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package, candidate: wrongComponent)) {
            XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositoryIdentityMismatch)
        }
    }

    func testLocalImportCannotBeSilentlyPromotedToRemoteUpdate() {
        let package = managedPackage(sourceKind: .localImport, repositoryTrust: .unknown)
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate())) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositoryIdentityMismatch) }
    }

    func testUnauthenticatedRemoteCandidateIsRejected() {
        let package = managedPackage()
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(trust: .unauthenticated))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .notEligibleManagedPackage) }
    }

    func testMissingSignedIndexVersionEvidenceIsRejected() {
        let package = managedPackage(includeIndexEvidence: false)
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate())) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .installedVersionEvidenceMissing) }
    }

    func testInvalidDebianVersionIsRejectedBeforeComparison() {
        let package = managedPackage(version: "not-a-version")
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: package,
            candidate: candidate(version: "1.0-2"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .invalidDebianVersion) }
        let validPackage = managedPackage()
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: validPackage,
            candidate: candidate(version: "not a version"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .invalidDebianVersion) }
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: validPackage,
            candidate: candidate(version: "1.0:2"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .invalidDebianVersion) }
        XCTAssertThrowsError(try ManagedRepositoryUpdateEligibility.validate(package: validPackage,
            candidate: candidate(version: "1.0-"))) { XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .invalidDebianVersion) }
    }

    func testCurrentRepositorySnapshotRequiresPinnedSignerAndCandidateMembership() throws {
        let remote = candidate()
        let repository = RepositoryRecord(id: repositoryID, name: "Example", baseURL: "https://repo.example",
            isEnabled: true, trustedKeyFingerprint: String(repeating: "A", count: 40), lastRefresh: Date(),
            refreshState: "verified", keyringSHA256: String(repeating: "c", count: 64),
            verifiedReleaseSHA256: String(repeating: "d", count: 64), verifiedSignerFingerprint: String(repeating: "A", count: 40))
        XCTAssertNoThrow(try ManagedRepositoryUpdateSnapshotEligibility.validate(repository: repository,
            candidate: remote, currentPackages: [remote]))
        XCTAssertThrowsError(try ManagedRepositoryUpdateSnapshotEligibility.validate(repository: repository,
            candidate: remote, currentPackages: [])) {
            XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositorySnapshotNotCurrent)
        }
        let wrongSigner = RepositoryRecord(id: repositoryID, name: "Example", baseURL: "https://repo.example",
            isEnabled: true, trustedKeyFingerprint: String(repeating: "A", count: 40), lastRefresh: Date(),
            refreshState: "verified", keyringSHA256: String(repeating: "c", count: 64),
            verifiedReleaseSHA256: String(repeating: "d", count: 64), verifiedSignerFingerprint: String(repeating: "B", count: 40))
        XCTAssertThrowsError(try ManagedRepositoryUpdateSnapshotEligibility.validate(repository: wrongSigner,
            candidate: remote, currentPackages: [remote])) {
            XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositorySnapshotNotCurrent)
        }
    }

    func testDisabledAndExpiredRepositorySnapshotsAreRejected() throws {
        let remote = candidate()
        let disabled = RepositoryRecord(id: repositoryID, name: "Example", baseURL: "https://repo.example",
            isEnabled: false, trustedKeyFingerprint: String(repeating: "A", count: 40), lastRefresh: Date(),
            refreshState: "verified", keyringSHA256: String(repeating: "c", count: 64),
            verifiedReleaseSHA256: String(repeating: "d", count: 64), verifiedSignerFingerprint: String(repeating: "A", count: 40))
        XCTAssertThrowsError(try ManagedRepositoryUpdateSnapshotEligibility.validate(repository: disabled,
            candidate: remote, currentPackages: [remote])) {
            XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositorySnapshotNotCurrent)
        }
        let expired = RepositoryRecord(id: repositoryID, name: "Example", baseURL: "https://repo.example",
            isEnabled: true, trustedKeyFingerprint: String(repeating: "A", count: 40), lastRefresh: Date(),
            refreshState: "verified", keyringSHA256: String(repeating: "c", count: 64),
            verifiedReleaseSHA256: String(repeating: "d", count: 64),
            verifiedReleaseFields: ["valid-until": "Sun, 01 Jan 2023 00:00:00 UTC"],
            verifiedSignerFingerprint: String(repeating: "A", count: 40))
        XCTAssertThrowsError(try ManagedRepositoryUpdateSnapshotEligibility.validate(repository: expired,
            candidate: remote, currentPackages: [remote], now: Date(timeIntervalSince1970: 1_800_000_000))) {
            XCTAssertEqual($0 as? ManagedRepositoryUpdateError, .repositorySnapshotExpired)
        }
    }

    func testDebianVersionComparatorHandlesEpochRevisionAndTilde() {
        let comparator = DebianVersionComparator()
        XCTAssertEqual(comparator.compare("2:1.0-1", "1:9.9-9"), .orderedDescending)
        XCTAssertEqual(comparator.compare("1.0~beta2-1", "1.0-1"), .orderedAscending)
        XCTAssertEqual(comparator.compare("1.0-2", "1.0-1"), .orderedDescending)
    }
}
