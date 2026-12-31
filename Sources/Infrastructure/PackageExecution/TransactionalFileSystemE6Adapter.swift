import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Transactional E6 adapter for explicitly allow-listed filesystem roots.
/// It is suitable for host-side integration tests and constrained deployments;
/// it does NOT elevate privileges or claim jailbreak-persona support.
public struct TransactionalFileSystemE6Adapter: E6IncrementalSystemWritePort, E6DeploymentRollbackPort, E6IncrementalDeploymentRollbackPort, Sendable {
    private let allowedDestinationRoots: [URL]
    private let allowedArtifactRoots: [URL]
    private let backupRoot: URL
    private let fileManager: FileManager

    public init(allowedDestinationRoots: [URL], allowedArtifactRoots: [URL], backupRoot: URL,
                fileManager: FileManager = .default) {
        self.allowedDestinationRoots = allowedDestinationRoots.map { $0.standardizedFileURL }
        self.allowedArtifactRoots = allowedArtifactRoots.map { $0.standardizedFileURL }
        self.backupRoot = backupRoot.standardizedFileURL
        self.fileManager = fileManager
    }

    public func execute(_ plan: E6DeploymentPlan) async throws -> E6DeploymentReceipt {
        try await execute(plan, onProgress: { _ in })
    }

    public func execute(_ plan: E6DeploymentPlan, onProgress: @escaping @Sendable (E6FileOperationProgress) async throws -> Void) async throws -> E6DeploymentReceipt {
        guard !plan.operations.isEmpty else { throw SystemWriteAdapterError.invalidPlan("DeploymentPlan 没有文件操作。") }
        try fileManager.createDirectory(at: backupRoot, withIntermediateDirectories: true)
        let transactionRoot = backupRoot.appendingPathComponent(plan.jobID.rawValue, isDirectory: true)
        try fileManager.createDirectory(at: transactionRoot, withIntermediateDirectories: true)
        var journal: [JournalEntry] = []
        var receiptArtifacts: [E6DeploymentArtifactReceipt] = []
        do {
            for (index, operation) in plan.operations.enumerated() {
                try await onProgress(.init(index: index, state: .started, operation: operation))
                let destination = try resolve(operation.destinationPath, roots: allowedDestinationRoots, label: "目标")
                let artifact = try resolve(operation.artifactReference, roots: allowedArtifactRoots, label: "制品")
                try rejectSymlinkPath(destination)
                try rejectSymlinkPath(artifact)
                let sourceDigest = try SHA256Digest.fileHex(at: artifact).digest
                guard sourceDigest == operation.expectedSHA256.lowercased() else {
                    throw SystemWriteAdapterError.digestMismatch("暂存制品摘要不匹配：\(artifact.path)")
                }
                let exists = fileManager.fileExists(atPath: destination.path)
                switch operation.operationKind {
                case .install:
                    guard !exists else { throw SystemWriteAdapterError.destinationConflict(destination.path) }
                    guard operation.expectedCurrentSHA256 == nil else { throw SystemWriteAdapterError.invalidPlan("新安装不能携带 expectedCurrentSHA256。") }
                case .replaceExisting:
                    guard exists else { throw SystemWriteAdapterError.destinationMissing(destination.path) }
                    guard let expected = operation.expectedCurrentSHA256 else { throw SystemWriteAdapterError.invalidPlan("替换操作必须提供 expectedCurrentSHA256。") }
                    let actual = try SHA256Digest.fileHex(at: destination).digest
                    guard actual == expected.lowercased() else { throw SystemWriteAdapterError.concurrentModification(destination.path) }
                }
                let parent = destination.deletingLastPathComponent()
                guard fileManager.fileExists(atPath: parent.path) else { throw SystemWriteAdapterError.destinationMissing(parent.path) }
                let temp = parent.appendingPathComponent(".im-stage-\(UUID().uuidString)")
                try fileManager.copyItem(at: artifact, to: temp)
                let stagedDigest = try SHA256Digest.fileHex(at: temp).digest
                guard stagedDigest == operation.expectedSHA256.lowercased() else {
                    try? fileManager.removeItem(at: temp)
                    throw SystemWriteAdapterError.digestMismatch("同卷暂存复验失败：\(temp.path)")
                }
                let backup = transactionRoot.appendingPathComponent(String(format: "%04d-%@.bak", index, destination.lastPathComponent))
                var hadOriginal = false
                if exists {
                    let originalAttributes = try fileManager.attributesOfItem(atPath: destination.path)
                    if let permissions = originalAttributes[.posixPermissions] {
                        try fileManager.setAttributes([.posixPermissions: permissions], ofItemAtPath: temp.path)
                    }
                    try fileManager.copyItem(at: destination, to: backup)
                    let backupDigest = try SHA256Digest.fileHex(at: backup).digest
                    guard backupDigest == operation.expectedCurrentSHA256?.lowercased() else {
                        try? fileManager.removeItem(at: temp)
                        throw SystemWriteAdapterError.digestMismatch("备份副本复验失败：\(backup.path)")
                    }
                    hadOriginal = true
                }
                do {
                    try synchronizeFile(at: temp)
                    try atomicRename(from: temp, to: destination)
                    try synchronizeDirectory(at: parent)
                    let readback = try SHA256Digest.fileHex(at: destination).digest
                    guard readback == operation.expectedSHA256.lowercased() else {
                        throw SystemWriteAdapterError.digestMismatch("写后 SHA256 复验失败：\(destination.path)")
                    }
                    journal.append(.init(destination: destination, backup: hadOriginal ? backup : nil,
                                         installedDigest: operation.expectedSHA256.lowercased()))
                    receiptArtifacts.append(.init(destinationPath: destination.path,
                        backupPath: hadOriginal ? backup.path : nil,
                        previousSHA256: operation.expectedCurrentSHA256?.lowercased(),
                        installedSHA256: operation.expectedSHA256.lowercased()))
                    try await onProgress(.init(index: index, state: .completed, operation: operation,
                        observedSHA256: readback, backupPath: hadOriginal ? backup.path : nil,
                        previousSHA256: operation.expectedCurrentSHA256?.lowercased()))
                } catch {
                    if hadOriginal {
                        let restore = parent.appendingPathComponent(".im-restore-\(UUID().uuidString)")
                        try? fileManager.copyItem(at: backup, to: restore)
                        try? atomicRename(from: restore, to: destination)
                        try? synchronizeDirectory(at: parent)
                    } else {
                        try? fileManager.removeItem(at: destination)
                    }
                    throw error
                }
            }
            return .init(transactionID: plan.jobID.rawValue, completedOperationCount: journal.count,
                         backupDirectory: transactionRoot.path,
                         verifiedSHA256: journal.map { $0.installedDigest }, artifacts: receiptArtifacts)
        } catch {
            var rollbackFailures: [String] = []
            for entry in journal.reversed() {
                do {
                    let current = try SHA256Digest.fileHex(at: entry.destination).digest
                    guard current == entry.installedDigest else { throw SystemWriteAdapterError.concurrentModification(entry.destination.path) }
                    if let backup = entry.backup {
                        let restore = entry.destination.deletingLastPathComponent().appendingPathComponent(".im-rollback-\(UUID().uuidString)")
                        try fileManager.copyItem(at: backup, to: restore)
                        try synchronizeFile(at: restore)
                        try atomicRename(from: restore, to: entry.destination)
                    } else {
                        try fileManager.removeItem(at: entry.destination)
                    }
                    try synchronizeDirectory(at: entry.destination.deletingLastPathComponent())
                } catch { rollbackFailures.append("\(entry.destination.path): \(error.localizedDescription)") }
            }
            if !rollbackFailures.isEmpty {
                throw SystemWriteAdapterError.rollbackIncomplete(original: error.localizedDescription,
                    failures: rollbackFailures, retainedBackup: transactionRoot.path)
            }
            throw error
        }
    }

    /// Explicit post-commit rollback. It refuses to overwrite a destination that
    /// changed after this transaction and keeps backup material for audit/recovery.
    public func rollback(_ receipt: E6DeploymentReceipt) throws {
        for artifact in receipt.artifacts.reversed() {
            let destination = URL(fileURLWithPath: artifact.destinationPath).standardizedFileURL
            _ = try resolve(destination.path, roots: allowedDestinationRoots, label: "回滚目标")
            try rejectSymlinkPath(destination)
            let previous = artifact.previousSHA256?.lowercased()
            let backup: URL?
            if let backupPath = artifact.backupPath, let previous {
                let candidate = URL(fileURLWithPath: backupPath).standardizedFileURL
                _ = try resolve(candidate.path, roots: [backupRoot], label: "回滚备份")
                try rejectSymlinkPath(candidate)
                guard try SHA256Digest.fileHex(at: candidate).digest == previous else {
                    throw SystemWriteAdapterError.digestMismatch("备份文件缺失或摘要不匹配：\(candidate.path)")
                }
                backup = candidate
            } else {
                guard artifact.backupPath == nil && previous == nil else {
                    throw SystemWriteAdapterError.invalidPlan("回滚备份路径与原始摘要不成对。")
                }
                backup = nil
            }
            let exists = fileManager.fileExists(atPath: destination.path)
            if let previous, exists, try SHA256Digest.fileHex(at: destination).digest == previous { continue }
            if previous == nil && !exists { continue }
            let current = try SHA256Digest.fileHex(at: destination).digest
            guard current == artifact.installedSHA256.lowercased() else {
                throw SystemWriteAdapterError.concurrentModification("回滚目标既非安装版本也非已恢复版本：\(destination.path)")
            }
            if let backup, let previous {
                let restore = destination.deletingLastPathComponent().appendingPathComponent(".im-explicit-rollback-\(UUID().uuidString)")
                try fileManager.copyItem(at: backup, to: restore)
                try synchronizeFile(at: restore)
                try atomicRename(from: restore, to: destination)
            } else {
                try fileManager.removeItem(at: destination)
            }
            try synchronizeDirectory(at: destination.deletingLastPathComponent())
            if let expected = artifact.previousSHA256 {
                guard try SHA256Digest.fileHex(at: destination).digest == expected else {
                    throw SystemWriteAdapterError.digestMismatch("回滚写后复验失败：\(destination.path)")
                }
            } else if fileManager.fileExists(atPath: destination.path) {
                throw SystemWriteAdapterError.unavailable("新安装制品回滚后仍然存在：\(destination.path)")
            }
        }
    }

    public func rollback(_ receipt: E6DeploymentReceipt,
        onProgress: @escaping @Sendable (E6RollbackProgress) async throws -> Void) async throws {
        for (index, artifact) in receipt.artifacts.enumerated().reversed() {
            try await onProgress(E6RollbackProgress(index: index, state: .started, artifact: artifact))
            try rollback(E6DeploymentReceipt(transactionID: receipt.transactionID, completedOperationCount: 1,
                artifacts: [artifact]))
            try await onProgress(E6RollbackProgress(index: index, state: .completed, artifact: artifact))
        }
    }

    private func resolve(_ path: String, roots: [URL], label: String) throws -> URL {
        guard path.hasPrefix("/"), !path.contains("\0") else { throw SystemWriteAdapterError.invalidPlan("\(label)路径必须是绝对路径。") }
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard roots.contains(where: { url.path == $0.path || url.path.hasPrefix($0.path.hasSuffix("/") ? $0.path : $0.path + "/") }) else {
            throw SystemWriteAdapterError.pathOutsideAllowList("\(label)路径不在允许根目录内：\(path)")
        }
        return url
    }

    private func rejectSymlinkPath(_ url: URL) throws {
        var cursor = url
        while cursor.path != "/" {
            let values = try? cursor.resourceValues(forKeys: [.isSymbolicLinkKey])
            if values?.isSymbolicLink == true { throw SystemWriteAdapterError.symbolicLinkRejected(cursor.path) }
            cursor.deleteLastPathComponent()
        }
    }

    private func atomicRename(from source: URL, to destination: URL) throws {
        let result = source.path.withCString { sourcePath in
            destination.path.withCString { destinationPath in
                #if canImport(Darwin) || canImport(Glibc)
                return rename(sourcePath, destinationPath)
                #else
                return -1
                #endif
            }
        }
        guard result == 0 else { throw SystemWriteAdapterError.unavailable("Atomic rename failed (errno=\(errno)): \(destination.path)") }
    }

    private func synchronizeFile(at url: URL) throws {
        #if canImport(Darwin) || canImport(Glibc)
        let descriptor = url.path.withCString { open($0, O_RDONLY) }
        guard descriptor >= 0 else { throw SystemWriteAdapterError.unavailable("Cannot open staged file for fsync: \(url.path)") }
        defer { _ = close(descriptor) }
        guard fsync(descriptor) == 0 else { throw SystemWriteAdapterError.unavailable("fsync failed for: \(url.path)") }
        #endif
    }

    private func synchronizeDirectory(at url: URL) throws {
        #if canImport(Darwin) || canImport(Glibc)
        let descriptor = url.path.withCString { open($0, O_RDONLY) }
        guard descriptor >= 0 else { throw SystemWriteAdapterError.unavailable("Cannot open parent directory for fsync: \(url.path)") }
        defer { _ = close(descriptor) }
        guard fsync(descriptor) == 0 else { throw SystemWriteAdapterError.unavailable("Directory fsync failed: \(url.path)") }
        #endif
    }

    private struct JournalEntry {
        let destination: URL
        let backup: URL?
        let installedDigest: String
    }
}

public extension SystemWriteAdapterError {
    static func invalidPlan(_ value: String) -> Self { .unavailable("Invalid plan: \(value)") }
    static func digestMismatch(_ value: String) -> Self { .unavailable("Digest mismatch: \(value)") }
    static func destinationConflict(_ value: String) -> Self { .unavailable("Destination already exists: \(value)") }
    static func destinationMissing(_ value: String) -> Self { .unavailable("Destination missing: \(value)") }
    static func concurrentModification(_ value: String) -> Self { .unavailable("Concurrent modification: \(value)") }
    static func pathOutsideAllowList(_ value: String) -> Self { .unavailable("Path outside allow-list: \(value)") }
    static func symbolicLinkRejected(_ value: String) -> Self { .unavailable("Symbolic link rejected: \(value)") }
    static func rollbackIncomplete(original: String, failures: [String], retainedBackup: String) -> Self {
        .unavailable("Rollback incomplete: \(original); failures=\(failures.joined(separator: "; ")); backup retained at \(retainedBackup)")
    }
}
