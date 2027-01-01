import Foundation
#if canImport(Darwin)
import Darwin
#endif

public protocol DPKGPackageCommandExecuting: Sendable {
    func removePackage(identifier: String, databaseRoot: String) throws
}

public protocol JailbreakFileMutationExecuting: Sendable {
    func directoryExists(_ url: URL) throws -> Bool
    func itemExists(_ url: URL) throws -> Bool
    func isSymbolicLink(_ url: URL) throws -> Bool
    func install(_ data: Data, at destination: URL, expectedSHA256: String) throws
    func readData(at url: URL) throws -> Data
    func replace(_ data: Data, at destination: URL, expectedCurrentSHA256: String, expectedNewSHA256: String) throws
    func removeIfMatches(_ url: URL, expectedSHA256: String) throws
}

/// Persona99-backed filesystem adapter. File reads and mutations are delegated to the shared
/// descriptor-relative Persona99 Execution Core; DPKG command execution uses the same persona.
public struct JailbreakFileMutationExecutor: JailbreakFileMutationExecuting, DPKGPackageCommandExecuting, Sendable {
    private let fileManager: FileManager
    public init(fileManager: FileManager = .default) { self.fileManager = fileManager }

    public func removePackage(identifier: String, databaseRoot: String) throws {
        #if canImport(Darwin)
        guard identifier.range(of: "^[a-z0-9][a-z0-9+.-]*$", options: .regularExpression) != nil else {
            throw FileMutationError.invalidDestination("DPKG Package ID 格式无效。")
        }
        let suffixes = ["/var/lib/dpkg", "/Library/dpkg"]
        guard let suffix = suffixes.first(where: { databaseRoot.hasSuffix($0) }),
              URL(fileURLWithPath: databaseRoot).standardizedFileURL.path == databaseRoot else {
            throw FileMutationError.invalidDestination("DPKG 数据库根目录不属于已识别布局。")
        }
        let prefix = String(databaseRoot.dropLast(suffix.count))
        let executableCandidates = [prefix + "/usr/bin/dpkg", prefix + "/bin/dpkg"]
        guard executableCandidates.contains(where: { fileManager.isExecutableFile(atPath: $0) }) else {
            throw FileMutationError.privilegeUnavailable("无法在已确认的 Bootstrap 根目录找到 dpkg 可执行文件。")
        }
        let installationRoot = prefix.isEmpty ? "/" : prefix
        _ = try runPersona99Command("dpkg", ["--root=\(installationRoot)", "--admindir=\(databaseRoot)", "--remove", identifier], executableCandidates: executableCandidates)
        #else
        throw FileMutationError.privilegeUnavailable("当前平台不能执行越狱 DPKG 卸载。")
        #endif
    }

    public func directoryExists(_ url: URL) throws -> Bool {
        #if canImport(Darwin)
        let result = try Persona99ExecutionCore.execute(operation: "inspect", destination: url)
        return result.exists && result.isDirectory && !result.isSymbolicLink
        #else
        return false
        #endif
    }

    public func itemExists(_ url: URL) throws -> Bool {
        #if canImport(Darwin)
        return try Persona99ExecutionCore.execute(operation: "inspect", destination: url).exists
        #else
        return false
        #endif
    }

    public func isSymbolicLink(_ url: URL) throws -> Bool {
        #if canImport(Darwin)
        return try Persona99ExecutionCore.execute(operation: "inspect", destination: url).isSymbolicLink
        #else
        return true
        #endif
    }

    public func install(_ data: Data, at destination: URL, expectedSHA256: String) throws {
        #if canImport(Darwin)
        guard SHA256Digest.hex(data) == expectedSHA256.lowercased() else {
            throw FileMutationError.digestMismatch("安装输入摘要不匹配：\(destination.path)")
        }
        let source = fileManager.temporaryDirectory.appendingPathComponent("im-persona99-source-\(UUID().uuidString)")
        defer { try? fileManager.removeItem(at: source) }
        try data.write(to: source, options: .atomic)
        _ = try Persona99ExecutionCore.execute(operation: "install", destination: destination,
            source: source, expectedNew: expectedSHA256)
        let readback = try readData(at: destination)
        guard SHA256Digest.hex(readback) == expectedSHA256.lowercased() else {
            throw FileMutationError.digestMismatch("Persona99 原子发布后复验失败：\(destination.path)")
        }
        #else
        throw FileMutationError.privilegeUnavailable("当前平台不是 iOS/Darwin，不能执行越狱目录写入。")
        #endif
    }

    public func readData(at url: URL) throws -> Data {
        #if canImport(Darwin)
        // The privileged worker validates the result file's parent as a 0700 channel
        // directory. iOS's shared temporary directory is not private, so each read gets
        // its own randomly named private subdirectory.
        let resultDirectory = fileManager.temporaryDirectory
            .appendingPathComponent("im-persona99-read-\(UUID().uuidString)", isDirectory: true)
        try fileManager.createDirectory(at: resultDirectory, withIntermediateDirectories: true,
                                        attributes: [.posixPermissions: NSNumber(value: 0o700)])
        let result = resultDirectory.appendingPathComponent("result.data")
        defer { try? fileManager.removeItem(at: resultDirectory) }
        _ = try Persona99ExecutionCore.execute(operation: "read", destination: url, result: result)
        return try Data(contentsOf: result, options: [.mappedIfSafe])
        #else
        throw FileMutationError.privilegeUnavailable("当前平台不支持越狱目录读取。")
        #endif
    }

    public func replace(_ data: Data, at destination: URL, expectedCurrentSHA256: String, expectedNewSHA256: String) throws {
        #if canImport(Darwin)
        guard SHA256Digest.hex(data) == expectedNewSHA256.lowercased() else {
            throw FileMutationError.digestMismatch("更新内容哈希不匹配：\(destination.path)")
        }
        let source = fileManager.temporaryDirectory.appendingPathComponent("im-persona99-update-\(UUID().uuidString)")
        defer { try? fileManager.removeItem(at: source) }
        try data.write(to: source, options: .atomic)
        _ = try Persona99ExecutionCore.execute(operation: "replace", destination: destination,
            source: source, expectedCurrent: expectedCurrentSHA256, expectedNew: expectedNewSHA256)
        let readback = try readData(at: destination)
        guard SHA256Digest.hex(readback) == expectedNewSHA256.lowercased() else {
            throw FileMutationError.digestMismatch("Persona99 原子交换后复验失败：\(destination.path)")
        }
        #else
        throw FileMutationError.privilegeUnavailable("当前平台不是 iOS/Darwin，不能执行越狱目录更新。")
        #endif
    }

    public func removeIfMatches(_ url: URL, expectedSHA256: String) throws {
        #if canImport(Darwin)
        _ = try Persona99ExecutionCore.execute(operation: "remove", destination: url, expectedCurrent: expectedSHA256)
        #else
        throw FileMutationError.privilegeUnavailable("当前平台不支持越狱目录回滚。")
        #endif
    }

    #if canImport(Darwin)

    func runPersona99Command(_ command: String, _ arguments: [String], allowNonzero: Bool = false, executableCandidates: [String]? = nil) throws -> (status: Int32, output: String) {
        let defaults: [String]
        switch command {
        case "dpkg": defaults = ["/usr/bin/dpkg", "/bin/dpkg"]
        case "dpkg-deb": defaults = ["/usr/bin/dpkg-deb", "/bin/dpkg-deb"]
        case "dpkg-query": defaults = ["/usr/bin/dpkg-query", "/bin/dpkg-query"]
        default: throw FileMutationError.invalidDestination("Persona99 Worker 不允许执行命令：\(command)")
        }
        let candidates = executableCandidates ?? defaults
        guard let executable = candidates.first(where: { Persona99DPKGPackageManagerAdapter.isRootOwnedExecutable(at: $0) }) else {
            throw FileMutationError.privilegeUnavailable("找不到系统命令：\(command)")
        }
        guard executable.hasPrefix("/"), !executable.contains("\0"),
              arguments.allSatisfy({ !$0.contains("\0") }) else {
            throw FileMutationError.invalidDestination("Persona99 命令参数包含非法字符。")
        }
        let response = try Persona99ExecutionCore.executeCommand(name: command, executable: executable,
            arguments: arguments, allowNonzero: allowNonzero)
        let status = response.commandStatus ?? -1
        let output = response.commandOutput ?? response.message ?? ""
        guard response.ok else {
            throw FileMutationError.commandFailed(response.message ?? "Persona99 Worker 命令请求失败。")
        }
        if status != 0 && !allowNonzero {
            throw FileMutationError.commandFailed("\(command) 执行失败（\(status)）：\(output)")
        }
        return (status, output)
    }
    #endif
}

enum Persona99CommandExecutionLimits {
    static let maximumCapturedOutputBytes = 64 * 1024
    static func timeout(for command: String) -> TimeInterval { command == "dpkg" ? 300 : 30 }
}

public enum FileMutationError: Error, LocalizedError, Equatable {
    case privilegeUnavailable(String), commandFailed(String), commandTimedOut(String), invalidDestination(String), destinationAlreadyExists(String), digestMismatch(String)
    public var errorDescription: String? {
        switch self {
        case .privilegeUnavailable(let value), .commandFailed(let value), .commandTimedOut(let value), .invalidDestination(let value), .destinationAlreadyExists(let value), .digestMismatch(let value): return value
        }
    }
}
