import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// DPKG commands are spawned directly with Persona 99 (uid/gid 0), using the
/// Build38 process-execution mechanism.
public struct Persona99DPKGPackageManagerAdapter: E6DPKGPackageManagerPort, Sendable {
    private let executor: JailbreakFileMutationExecutor
    private let databaseRoot: String
    private let executable: String

    public init(executor: JailbreakFileMutationExecutor = .init(), databaseRoot: String = "/var/lib/dpkg",
                executable: String = "/usr/bin/dpkg") {
        self.executor = executor; self.databaseRoot = databaseRoot; self.executable = executable
    }

    public func install(_ request: E6DPKGInstallRequest) async throws -> E6DPKGInstallResult {
        let sourceURL = URL(fileURLWithPath: request.stagedDEBPath).standardizedFileURL
        guard let debBytes = try DurablePOSIXFile.readInventoryArtifact(sourceURL, maximumBytes: 1024 * 1024 * 1024) else {
            throw SystemWriteAdapterError.unavailable("待安装 DEB 不存在。")
        }
        let digest = SHA256Digest.hex(debBytes)
        guard digest == request.sha256.lowercased() else { throw SystemWriteAdapterError.unavailable("DPKG DEB 摘要不匹配。") }
        // Stage in the app-owned temporary container, never under /var/lib/dpkg:
        // the app process is not Persona99 and must not need write access to the
        // package-manager database merely to prepare an immutable input snapshot.
        let resolvedTemporaryDirectory = FileManager.default.temporaryDirectory
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let snapshotRoot = Self.stagingDirectory(temporaryDirectory: resolvedTemporaryDirectory)
        try DurablePOSIXFile.ensurePrivateDirectory(snapshotRoot)
        let snapshot = snapshotRoot.appendingPathComponent(UUID().uuidString + ".deb")
        // Register cleanup before publication: writeAtomically may report a durability
        // failure after rename, in which case the snapshot can already exist.
        defer { try? DurablePOSIXFile.removeRegularFile(snapshot) }
        try DurablePOSIXFile.writeAtomically(debBytes, to: snapshot, permissions: 0o600)
        #if canImport(Darwin)
        let metadata = try executor.runPersona99Command("dpkg-deb", ["-f", snapshot.path, "Package", "Version", "Architecture"],
            executableCandidates: executableCandidates("dpkg-deb"))
        let fields = metadata.output.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: .newlines)
        let actualArchitecture = fields.count >= 3 ? fields[2].trimmingCharacters(in: .whitespacesAndNewlines) : ""
        let architectureMatches: Bool
        if let requestedArchitecture = request.architecture {
            architectureMatches = actualArchitecture == "all" || actualArchitecture.caseInsensitiveCompare(requestedArchitecture) == .orderedSame
        } else {
            architectureMatches = true
        }
        guard metadata.status == 0, fields.count >= 3,
              fields[0].trimmingCharacters(in: .whitespacesAndNewlines).caseInsensitiveCompare(request.packageIdentifier) == .orderedSame,
              fields[1].trimmingCharacters(in: .whitespacesAndNewlines) == request.version,
              architectureMatches else {
            throw SystemWriteAdapterError.invalidPlan("下载 DEB 的 Control Package/Version/Architecture 与已验证远端身份不一致；拒绝交给 DPKG。")
        }
        let root = try installationRoot()
        let result = try executor.runPersona99Command("dpkg", ["--root=\(root)", "--admindir=\(databaseRoot)", "--install", snapshot.path], executableCandidates: executableCandidates("dpkg"))
        guard result.status == 0 else { return .init(state: .failed, packageIdentifier: request.packageIdentifier, requestedVersion: request.version, installedVersion: nil, diagnostic: result.output) }
        return try await query(packageIdentifier: request.packageIdentifier)
        #else
        throw SystemWriteAdapterError.unavailable("Persona99 DPKG 仅支持目标 Darwin 越狱环境。")
        #endif
    }

    public func remove(packageIdentifier: String, purge: Bool) async throws -> E6DPKGInstallResult {
        guard packageIdentifier.range(of: "^[a-z0-9][a-z0-9+.-]*$", options: .regularExpression) != nil else {
            throw SystemWriteAdapterError.unavailable("DPKG Package ID 无效。")
        }
        #if canImport(Darwin)
        let action = purge ? "--purge" : "--remove"
        let root = try installationRoot()
        let result = try executor.runPersona99Command("dpkg", ["--root=\(root)", "--admindir=\(databaseRoot)", action, packageIdentifier], allowNonzero: true,
            executableCandidates: executableCandidates("dpkg"))
        guard result.status == 0 else {
            return .init(state: .failed, packageIdentifier: packageIdentifier, requestedVersion: "", installedVersion: nil, diagnostic: result.output)
        }
        return try await query(packageIdentifier: packageIdentifier)
        #else
        throw SystemWriteAdapterError.unavailable("Persona99 DPKG 仅支持目标 Darwin 越狱环境。")
        #endif
    }

    public func query(packageIdentifier: String) async throws -> E6DPKGInstallResult {
        guard packageIdentifier.range(of: "^[a-z0-9][a-z0-9+.-]*$", options: .regularExpression) != nil else {
            throw SystemWriteAdapterError.unavailable("DPKG Package ID 无效。")
        }
        #if canImport(Darwin)
        let root = try installationRoot()
        let result = try executor.runPersona99Command("dpkg-query", ["--root=\(root)", "--admindir=\(databaseRoot)", "-W", "-f=${db:Status-Abbrev}\\t${Version}", packageIdentifier], allowNonzero: true,
            executableCandidates: executableCandidates("dpkg-query"))
        guard result.status == 0 else {
            // A purged package has no status record. Only dpkg-query's explicit no-match
            // diagnostic (exit 1) proves absence; all other nonzero exits remain unknown.
            return DPKGQueryStatusParser.parseNoRecordExit(status: result.status, output: result.output, packageIdentifier: packageIdentifier)
        }
        return DPKGQueryStatusParser.parseSuccessfulOutput(result.output, packageIdentifier: packageIdentifier)
        #else
        throw SystemWriteAdapterError.unavailable("Persona99 DPKG 仅支持目标 Darwin 越狱环境。")
        #endif
    }

    private func installationRoot() throws -> String {
        let normalized = URL(fileURLWithPath: databaseRoot).standardizedFileURL.path
        guard normalized == databaseRoot,
              let suffix = ["/var/lib/dpkg", "/Library/dpkg"].first(where: { databaseRoot.hasSuffix($0) }) else {
            throw SystemWriteAdapterError.invalidPlan("DPKG 数据库路径不属于已识别布局，拒绝猜测安装根目录。")
        }
        let prefix = String(databaseRoot.dropLast(suffix.count))
        return prefix.isEmpty ? "/" : prefix
    }

    /// Returns a dedicated, app-owned staging directory outside the protected DPKG database.
    /// Kept internal for regression tests; the caller still creates it with 0700 permissions.
    static func stagingDirectory(temporaryDirectory: URL) -> URL {
        temporaryDirectory.standardizedFileURL.appendingPathComponent("InjectManager-DPKG-Staging", isDirectory: true)
    }

    /// FileManager.isExecutableFile uses the real uid/gid. The actual command runs under
    /// Persona 99, so candidate discovery must inspect the root-owned executable metadata
    /// rather than incorrectly requiring the unprivileged app uid to execute it.
    static func isRootOwnedExecutable(at path: String) -> Bool {
        #if canImport(Darwin)
        var value = stat()
        guard path.hasPrefix("/"), path == URL(fileURLWithPath: path).standardizedFileURL.path,
              path.withCString({ lstat($0, &value) }) == 0 else { return false }
        return (value.st_mode & S_IFMT) == S_IFREG && value.st_uid == 0 && (value.st_mode & 0o111) != 0
        #else
        return false
        #endif
    }

    private func executableCandidates(_ binary: String) -> [String] {
        let suffix = ["/var/lib/dpkg", "/Library/dpkg"].first(where: { databaseRoot.hasSuffix($0) }) ?? "/var/lib/dpkg"
        let prefix = String(databaseRoot.dropLast(suffix.count))
        let configured = binary == "dpkg" ? [executable] : []
        return configured + [prefix + "/usr/bin/" + binary, prefix + "/bin/" + binary,
                "/usr/bin/" + binary, "/bin/" + binary].filter { !$0.isEmpty }
    }

}
