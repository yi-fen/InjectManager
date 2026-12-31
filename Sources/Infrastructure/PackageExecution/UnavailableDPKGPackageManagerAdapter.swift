import Foundation

public struct UnavailableDPKGPackageManagerAdapter: E6DPKGPackageManagerPort, Sendable {
    public init() {}
    public func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult {
        .init(state: .unavailable, packageIdentifier: request.packageIdentifier,
              requestedVersion: request.version, installedVersion: nil,
              diagnostic: "当前运行环境没有经过验证的 E6 DPKG 执行适配器；未调用 dpkg，未安装。")
    }
    public func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        .init(state: .unavailable, packageIdentifier: packageIdentifier, requestedVersion: "", installedVersion: nil, diagnostic: "当前运行环境没有经过验证的 E6 DPKG 卸载适配器；未执行卸载。")
    }
    public func query(packageIdentifier: String) async throws -> E6DPKGInstallResult {
        .init(state: .unavailable, packageIdentifier: packageIdentifier,
              requestedVersion: "", installedVersion: nil,
              diagnostic: "当前运行环境没有经过验证的 DPKG 状态查询适配器。")
    }
}
