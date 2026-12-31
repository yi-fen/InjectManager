import Foundation

public struct E6DPKGPackageInstallationService: Sendable {
    private let manager: any E6DPKGPackageManagerPort
    public init(manager: any E6DPKGPackageManagerPort) { self.manager = manager }

    public func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult {
        guard request.stagedDEBPath.hasPrefix("/"),
              request.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              !request.packageIdentifier.isEmpty, !request.version.isEmpty else {
            throw SystemWriteAdapterError.invalidPlan("E6 DPKG 请求缺少有效路径、SHA256、Package ID 或 Version。")
        }
        let actual = try SHA256Digest.fileHex(at: URL(fileURLWithPath: request.stagedDEBPath))
        guard actual.digest == request.sha256 else {
            throw SystemWriteAdapterError.digestMismatch("E6 DPKG 输入 DEB SHA256 与请求不一致。")
        }
        let execution = try await manager.install(request)
        guard execution.packageIdentifier == request.packageIdentifier else {
            throw SystemWriteAdapterError.invalidPlan("DPKG 适配器返回的 Package ID 与请求不一致。")
        }
        // DPKG's database is authoritative: always query after the install command.
        let observed = try await manager.query(packageIdentifier: request.packageIdentifier)
        guard observed.packageIdentifier == request.packageIdentifier else {
            throw SystemWriteAdapterError.invalidPlan("DPKG 状态查询返回的 Package ID 与请求不一致。")
        }
        guard observed.state == .installed, observed.installedVersion == request.version else {
            return E6DPKGInstallResult(state: observed.state == .unavailable ? .unavailable : .pendingReconciliation,
                packageIdentifier: observed.packageIdentifier, requestedVersion: request.version,
                installedVersion: observed.installedVersion,
                diagnostic: execution.diagnostic + "；DPKG 状态查询：" + observed.diagnostic + "；未确认目标版本，必须对账，不触发 Managed 回退。")
        }
        return observed
    }

    public func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        guard packageIdentifier.range(of: "^[a-z0-9][a-z0-9+.-]*$", options: .regularExpression) != nil else {
            throw SystemWriteAdapterError.invalidPlan("DPKG Package ID 无效。")
        }
        let before = try await manager.query(packageIdentifier: packageIdentifier)
        guard before.state == .installed else { throw SystemWriteAdapterError.invalidPlan("卸载前未能确认 Package 已安装。") }
        let result = try await manager.remove(packageIdentifier: packageIdentifier, purge: purge)
        guard result.packageIdentifier.caseInsensitiveCompare(packageIdentifier) == .orderedSame else {
            throw SystemWriteAdapterError.invalidPlan("DPKG 卸载适配器返回的 Package ID 不匹配。")
        }
        let after = try await manager.query(packageIdentifier: packageIdentifier)
        guard after.state == .notInstalled else {
            return .init(state: .pendingReconciliation, packageIdentifier: packageIdentifier, requestedVersion: "",
                installedVersion: after.installedVersion, diagnostic: result.diagnostic + "；卸载后 DPKG 查询仍未确认移除：" + after.diagnostic)
        }
        return after
    }

    public func query(packageIdentifier: String) async throws -> E6DPKGInstallResult {
        try await manager.query(packageIdentifier: packageIdentifier)
    }
}
