import Foundation

/// Direct, short-lived Persona 99 execution adapter migrated from Build38.
public struct Persona99E6SystemWriteAdapter: E6IncrementalSystemWritePort, E6DeploymentRollbackPort, E6IncrementalDeploymentRollbackPort, Sendable {
    private let executor: any JailbreakFileMutationExecuting
    private let destinationRoots: [URL]
    private let artifactRoots: [URL]
    private let backupRoot: URL
    private let fileManager: FileManager

    public init(destinationRoots: [URL], artifactRoots: [URL], backupRoot: URL,
                executor: any JailbreakFileMutationExecuting = JailbreakFileMutationExecutor(), fileManager: FileManager = .default) {
        self.destinationRoots = destinationRoots.map { $0.standardizedFileURL }
        self.artifactRoots = artifactRoots.map { $0.standardizedFileURL }
        self.backupRoot = backupRoot.standardizedFileURL
        self.executor = executor
        self.fileManager = fileManager
    }

    public func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        try await execute(plan, onProgress: { _ in })
    }

    public func execute(_ plan: E6DeploymentPlan,
                        onProgress: @escaping @Sendable (E6FileOperationProgress) async throws -> Void) async throws -> E6DeploymentReceipt {
        guard !plan.operations.isEmpty else { throw SystemWriteAdapterError.unavailable("DeploymentPlan 为空。") }
        guard plan.jobID.rawValue.range(of: "^[A-Za-z0-9-]+$", options: .regularExpression) != nil else {
            throw SystemWriteAdapterError.invalidPlan("Persona99 事务 ID 格式无效。")
        }
        try DurablePOSIXFile.ensurePrivateDirectory(backupRoot)
        let transactionBackup = backupRoot.appendingPathComponent(plan.jobID.rawValue, isDirectory: true)
        try DurablePOSIXFile.ensurePrivateDirectory(transactionBackup)
        var receipts: [E6DeploymentArtifactReceipt] = []
        do {
            for (index, operation) in plan.operations.enumerated() {
                try Task.checkCancellation()
                let destination = try resolveDestination(operation)
                let artifact = try resolve(operation.artifactReference, roots: artifactRoots, label: "制品")
                guard let payload = try DurablePOSIXFile.readInventoryArtifact(artifact, maximumBytes: 512 * 1024 * 1024) else {
                    throw SystemWriteAdapterError.unavailable("暂存制品不存在：\(artifact.path)")
                }
                let digest = SHA256Digest.hex(payload)
                guard digest == operation.expectedSHA256.lowercased() else {
                    throw SystemWriteAdapterError.unavailable("暂存制品 SHA256 不匹配：\(artifact.path)")
                }
                var backupPath: String?
                var previousDigest: String?
                var adoptExistingUnchanged = false
                if operation.operationKind == .install {
                    // Green Path may adopt a plugin that is already present through a native
                    // association. Exact byte identity makes the first Managed receipt idempotent;
                    // a different existing file must not be overwritten by an install operation.
                    if try executor.itemExists(destination) {
                        if try executor.isSymbolicLink(destination) || executor.directoryExists(destination) {
                            throw SystemWriteAdapterError.unavailable("安装目标是目录或符号链接，拒绝覆盖：\(destination.path)")
                        }
                        let existing = try executor.readData(at: destination)
                        let existingDigest = SHA256Digest.hex(existing)
                        guard existingDigest == digest else {
                            throw SystemWriteAdapterError.unavailable("目标文件已存在且内容不同，请使用更新/重装流程：\(destination.path)")
                        }
                        previousDigest = existingDigest
                        adoptExistingUnchanged = true
                    }
                } else if operation.operationKind == .replaceExisting {
                    guard let expectedOld = operation.expectedCurrentSHA256 else {
                        throw SystemWriteAdapterError.unavailable("替换操作缺少 expectedCurrentSHA256。")
                    }
                    let old = try executor.readData(at: destination)
                    let oldDigest = SHA256Digest.hex(old)
                    guard oldDigest == expectedOld.lowercased() else {
                        throw SystemWriteAdapterError.unavailable("替换前文件已被外部修改：\(destination.path)")
                    }
                    let backup = transactionBackup.appendingPathComponent(String(format: "%04d-%@.bak", index, destination.lastPathComponent))
                    try DurablePOSIXFile.writeAtomically(old, to: backup, permissions: 0o600)
                    backupPath = backup.path
                    previousDigest = oldDigest
                }
                // Persist the backup handle before the destructive mutation starts.
                try await onProgress(.init(index: index, state: .started, operation: operation,
                                           backupPath: backupPath, previousSHA256: previousDigest))
                try Task.checkCancellation()
                if !adoptExistingUnchanged {
                    switch operation.operationKind {
                    case .install:
                        try executor.install(payload, at: destination, expectedSHA256: digest)
                    case .replaceExisting:
                        guard let previousDigest else { throw SystemWriteAdapterError.unavailable("替换前摘要缺失。") }
                        try executor.replace(payload, at: destination, expectedCurrentSHA256: previousDigest, expectedNewSHA256: digest)
                    }
                }
                // Record the mutation before a second independent read-back so a read-back failure
                // still enters the reverse rollback list.
                receipts.append(.init(destinationPath: destination.path, backupPath: backupPath,
                                      previousSHA256: previousDigest, installedSHA256: digest))
                try Task.checkCancellation()
                let readback = try executor.readData(at: destination)
                let observed = SHA256Digest.hex(readback)
                guard observed == digest else { throw SystemWriteAdapterError.unavailable("Persona99 写后复验失败：\(destination.path)") }
                try await onProgress(.init(index: index, state: .completed, operation: operation,
                    observedSHA256: observed, backupPath: backupPath, previousSHA256: previousDigest))
            }
            return .init(transactionID: plan.jobID.rawValue, completedOperationCount: receipts.count,
                         backupDirectory: transactionBackup.path, verifiedSHA256: receipts.map(\.installedSHA256), artifacts: receipts)
        } catch {
            var rollbackFailures: [String] = []
            for receipt in receipts.reversed() {
                do { try rollbackOne(receipt) }
                catch { rollbackFailures.append("\(receipt.destinationPath): \(error.localizedDescription)") }
            }
            if !rollbackFailures.isEmpty {
                throw SystemWriteAdapterError.rollbackIncomplete(original: error.localizedDescription,
                    failures: rollbackFailures, retainedBackup: transactionBackup.path)
            }
            throw error
        }
    }

    public func rollback(_ receipt: E6DeploymentReceipt) throws {
        for artifact in receipt.artifacts.reversed() { try rollbackOne(artifact) }
    }
    public func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        for (index, artifact) in receipt.artifacts.enumerated().reversed() {
            try await onProgress(E6RollbackProgress(index: index, state: .started, artifact: artifact))
            try rollbackOne(artifact)
            try await onProgress(E6RollbackProgress(index: index, state: .completed, artifact: artifact))
        }
    }

    private func rollbackOne(_ artifact: E6DeploymentArtifactReceipt) throws {
        let destination = URL(fileURLWithPath: artifact.destinationPath).standardizedFileURL
        _ = try resolve(destination.path, roots: destinationRoots, label: "回滚目标")
        let previous = artifact.previousSHA256?.lowercased()
        let backup: URL?
        if let backupPath = artifact.backupPath, let previous {
            let candidate = URL(fileURLWithPath: backupPath).standardizedFileURL
            _ = try resolve(candidate.path, roots: [backupRoot], label: "事务备份")
            guard let old = try DurablePOSIXFile.readInventoryArtifact(candidate, maximumBytes: 512 * 1024 * 1024),
                  SHA256Digest.hex(old) == previous else {
                throw SystemWriteAdapterError.unavailable("事务备份缺失或摘要不匹配：\(candidate.path)")
            }
            backup = candidate
        } else {
            guard artifact.backupPath == nil && previous == nil else {
                throw SystemWriteAdapterError.invalidPlan("回滚备份路径与原始摘要不成对。")
            }
            backup = nil
        }
        // Idempotent recovery: an exact previous-state file (or an absent originally-new
        // destination) is already rolled back. Never overwrite an unknown external version.
        if let previous, fileManager.fileExists(atPath: destination.path) {
            let current = try executor.readData(at: destination)
            if SHA256Digest.hex(current) == previous { return }
        } else if previous == nil && !fileManager.fileExists(atPath: destination.path) {
            return
        }
        let current = try executor.readData(at: destination)
        guard SHA256Digest.hex(current) == artifact.installedSHA256.lowercased() else {
            throw SystemWriteAdapterError.unavailable("回滚目标既非安装版本也非已恢复版本：\(destination.path)")
        }
        if let backup, let previous {
            let old = try DurablePOSIXFile.readInventoryArtifact(backup, maximumBytes: 512 * 1024 * 1024)!
            try executor.replace(old, at: destination, expectedCurrentSHA256: artifact.installedSHA256,
                                expectedNewSHA256: previous)
        } else {
            try executor.removeIfMatches(destination, expectedSHA256: artifact.installedSHA256)
        }
    }

    private func resolveDestination(_ operation: E6FileOperation) throws -> URL {
        let raw: URL
        switch operation.destinationKind {
        case .absoluteVerified: raw = URL(fileURLWithPath: operation.destinationPath).standardizedFileURL
        case .relativeToInjectionRoot:
            guard !operation.destinationPath.hasPrefix("/"),
                  !operation.destinationPath.split(separator: "/").contains(".."),
                  let root = destinationRoots.first else {
                throw SystemWriteAdapterError.unavailable("相对部署路径无效或未配置注入根目录。")
            }
            raw = root.appendingPathComponent(operation.destinationPath).standardizedFileURL
        }
        return try resolve(raw.path, roots: destinationRoots, label: "目标")
    }

    private func resolve(_ path: String, roots: [URL], label: String) throws -> URL {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard roots.contains(where: { url.path == $0.path || url.path.hasPrefix($0.path.hasSuffix("/") ? $0.path : $0.path + "/") }) else {
            throw SystemWriteAdapterError.unavailable("\(label)路径超出允许范围：\(url.path)")
        }
        return url
    }
}

public enum Persona99ExecutionConfigurationError: Error, LocalizedError, Equatable {
    case noVerifiedInjectionDirectory, ambiguousInjectionDirectory, unsafeDirectory(String)
    public var errorDescription: String? {
        switch self {
        case .noVerifiedInjectionDirectory: return "E7 未发现可用于 Persona99 部署的已验证注入目录。"
        case .ambiguousInjectionDirectory: return "E7 发现多个候选注入目录，拒绝自动选择。"
        case .unsafeDirectory(let path): return "Persona99 部署目录不安全：\(path)"
        }
    }
}

/// Explicit, environment-derived roots for the direct Persona99 adapter. No Helper/IPC/daemon is involved.
public struct Persona99ExecutionConfiguration: Sendable {
    public let injectionDirectory: URL
    public let artifactRoot: URL
    public let backupRoot: URL

    public init(injectionDirectory: URL, artifactRoot: URL, backupRoot: URL) throws {
        let destination = injectionDirectory.standardizedFileURL
        let artifacts = artifactRoot.standardizedFileURL
        let backups = backupRoot.standardizedFileURL
        guard destination.path.hasPrefix("/"), destination.path != "/",
              artifacts.path.hasPrefix("/"), backups.path.hasPrefix("/") else {
            throw Persona99ExecutionConfigurationError.unsafeDirectory(injectionDirectory.path)
        }
        self.injectionDirectory = destination
        self.artifactRoot = artifacts
        self.backupRoot = backups
    }

    public init(paths: InjectionPathSnapshot, artifactRoot: URL, backupRoot: URL) throws {
        let primary = paths.records.filter {
            $0.role == .primaryInjectionDirectory && $0.exists && !$0.isSymbolicLink &&
            ($0.confidence == .verified || $0.confidence == .strong) && $0.framework != .unknown
        }
        let filter = paths.records.filter {
            $0.role == .filterPlistDirectory && $0.exists && !$0.isSymbolicLink && $0.framework != .unknown
        }
        let candidates = Set(primary.map(\.path)).intersection(Set(filter.map(\.path)))
        guard !candidates.isEmpty else { throw Persona99ExecutionConfigurationError.noVerifiedInjectionDirectory }
        guard candidates.count == 1, let path = candidates.first else {
            throw Persona99ExecutionConfigurationError.ambiguousInjectionDirectory
        }
        let url = URL(fileURLWithPath: path, isDirectory: true).standardizedFileURL
        guard url.path == path, url.path.hasPrefix("/"), url.path != "/" else {
            throw Persona99ExecutionConfigurationError.unsafeDirectory(path)
        }
        try self.init(injectionDirectory: url, artifactRoot: artifactRoot, backupRoot: backupRoot)
    }
}
