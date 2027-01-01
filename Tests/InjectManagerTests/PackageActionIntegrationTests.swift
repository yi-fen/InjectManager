import XCTest
@testable import InjectManager

final class PackageActionIntegrationTests: XCTestCase {
    func testDPKGRemovalRequiresPreflightAndPostRemovalNotInstalledEvidence() async throws {
        let manager = PackageActionDPKGManagerMock()
        let service = E6DPKGPackageInstallationService(manager: manager)
        let result = try await service.remove(packageIdentifier: "com.example.sample", purge: false)
        XCTAssertEqual(result.state, .notInstalled)
        let removeCalls = await manager.removeCalls
        let queryCalls = await manager.queryCalls
        XCTAssertEqual(removeCalls, 1)
        XCTAssertEqual(queryCalls, 2)
    }

    func testDPKGRemovalDoesNotProceedWhenPackageIsNotConfirmedInstalled() async throws {
        let manager = PackageActionDPKGManagerMock(initialState: .notInstalled)
        let service = E6DPKGPackageInstallationService(manager: manager)
        do {
            _ = try await service.remove(packageIdentifier: "com.example.sample", purge: true)
            XCTFail("Expected preflight rejection")
        } catch {
            let removeCalls = await manager.removeCalls
            XCTAssertEqual(removeCalls, 0)
        }
    }

    func testUnavailableAdapterNeverClaimsRemoval() async throws {
        let adapter = UnavailableDPKGPackageManagerAdapter()
        let result = try await adapter.remove(packageIdentifier: "com.example.sample", purge: false)
        XCTAssertEqual(result.state, .unavailable)
    }
}

private actor PackageActionDPKGManagerMock: E6DPKGPackageManagerPort {
    private var state: E6DPKGInstallState
    private(set) var removeCalls = 0
    private(set) var queryCalls = 0
    init(initialState: E6DPKGInstallState = .installed) { state = initialState }

    func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult {
        .init(state: .installed, packageIdentifier: request.packageIdentifier, requestedVersion: request.version,
              installedVersion: request.version, diagnostic: "mock")
    }
    func query(packageIdentifier: String) async throws -> E6DPKGInstallResult {
        queryCalls += 1
        return .init(state: state, packageIdentifier: packageIdentifier, requestedVersion: "",
                     installedVersion: state == .installed ? "1.0" : nil, diagnostic: "mock query")
    }
    func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        removeCalls += 1
        state = .notInstalled
        return .init(state: .notInstalled, packageIdentifier: packageIdentifier, requestedVersion: "",
                     installedVersion: nil, diagnostic: "mock remove")
    }
}
