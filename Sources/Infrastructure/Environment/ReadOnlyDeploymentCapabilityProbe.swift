import Foundation

/// Read-only assessment of already discovered deployment directories.
/// It never creates a probe file and never claims Persona99 elevated write access.
public struct ReadOnlyDeploymentCapabilityProbe: DeploymentCapabilityDetecting, Sendable {
    private let isDirectory: @Sendable (String) -> Bool
    private let isSymlink: @Sendable (String) -> Bool
    private let isWritable: @Sendable (String) -> Bool
    public init(isDirectory: @escaping @Sendable (String) -> Bool = { FrameworkFileAccess.directory($0) },
                isSymlink: @escaping @Sendable (String) -> Bool = { FrameworkFileAccess.symlink($0) },
                isWritable: @escaping @Sendable (String) -> Bool = { FileManager.default.isWritableFile(atPath: $0) }) {
        self.isDirectory = isDirectory; self.isSymlink = isSymlink; self.isWritable = isWritable
    }
    public func assess(paths: InjectionPathSnapshot) async -> DeploymentCapabilityProfile {
        let candidates = paths.records.filter { $0.role == .primaryInjectionDirectory || $0.role == .filterPlistDirectory || $0.role == .bundleTweakDirectory }
        let results = candidates.map { record -> DeploymentPathCapability in
            let link = isSymlink(record.path) || record.isSymbolicLink
            let directory = isDirectory(record.path) && !link
            let writable = directory ? isWritable(record.path) : nil
            let state: DeploymentPathAssessmentState = link ? .blocked : (directory ? .candidate : .unknown)
            let reason: String
            if link { reason = "路径为符号链接；不能作为未经解析的直接部署目标。" }
            else if !directory { reason = "目录不存在或不可访问；不创建目录进行探测。" }
            else if writable == true { reason = "当前进程报告可写；这不代表 Persona99 执行身份、目标卷语义或事务能力已验证。" }
            else { reason = "目录存在；当前进程写权限不足或未知。实际执行时由共享 Persona99 Execution Core 独立执行权限与所有权预检。" }
            return .init(path: record.path, exists: directory || link, isSymbolicLink: link, isDirectory: directory,
                         currentProcessWritable: writable, assessment: state, reason: reason)
        }
        return .init(paths: results, elevatedWriteCapability: .unknown,
                     notes: ["只读检查，没有创建/删除测试文件。", "FileManager 当前进程可写状态不能替代 Persona99 执行身份与提权能力验证。", "配置部署成功不代表目标进程已加载或注入成功。"])
    }
}
