import Foundation
import InjectManagerRuntimeBridgeC

public struct RuntimeRootSnapshot: Equatable, Sendable {
    public let librootJBRootPrefix: String?
    public let rootHideJBRoot: String?
    public let hasLibrootPrefixAPI: Bool
    public let hasRootHideJBRootAPI: Bool
}

/// Read-only jailbreak runtime bridge. Symbols are resolved dynamically so the app does not hard-link
/// to a specific jailbreak bootstrap. This adapter only discovers paths; it never writes.
public enum RuntimeJailbreakBridge {
    private static let capacity = 4096
    public static func snapshot() -> RuntimeRootSnapshot {
        let flags = im_runtime_capabilities()
        return .init(librootJBRootPrefix: copyPath(im_runtime_copy_libroot_jbroot_prefix),
                     rootHideJBRoot: copyPath(im_runtime_copy_roothide_jbroot_root),
                     hasLibrootPrefixAPI: (flags & 1) != 0, hasRootHideJBRootAPI: (flags & 2) != 0)
    }
    public static func rootHidePhysicalPath(for bootstrapPath: String) -> String? {
        guard isSafeAbsolutePath(bootstrapPath) else { return nil }
        var output = [CChar](repeating: 0, count: capacity)
        let result = bootstrapPath.withCString { input in
            output.withUnsafeMutableBufferPointer { im_runtime_copy_roothide_jbroot_path(input, $0.baseAddress, $0.count) }
        }
        guard result == 1 else { return nil }
        let value = String(decoding: output.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return isSafeAbsolutePath(value) ? value : nil
    }
    public static func executableAdjacentJBRoot() -> String? {
        var directory = (Bundle.main.executableURL ?? URL(fileURLWithPath: ProcessInfo.processInfo.arguments.first ?? "/"))
            .deletingLastPathComponent()
        for _ in 0..<10 {
            let link = directory.appendingPathComponent(".jbroot", isDirectory: true)
            if let destination = try? FileManager.default.destinationOfSymbolicLink(atPath: link.path) {
                let resolved = URL(fileURLWithPath: destination, relativeTo: link.deletingLastPathComponent()).resolvingSymlinksInPath().standardizedFileURL.path
                var isDirectory: ObjCBool = false
                if resolved.hasPrefix("/"), FileManager.default.fileExists(atPath: resolved, isDirectory: &isDirectory), isDirectory.boolValue { return resolved }
            }
            let parent = directory.deletingLastPathComponent()
            if parent.path == directory.path { break }
            directory = parent
        }
        return nil
    }
    private static func copyPath(_ function: (UnsafeMutablePointer<CChar>?, Int) -> Int32) -> String? {
        var storage = [CChar](repeating: 0, count: capacity)
        let result = storage.withUnsafeMutableBufferPointer { function($0.baseAddress, $0.count) }
        guard result == 1 else { return nil }
        let value = String(decoding: storage.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return isSafeAbsolutePath(value) ? value : nil
    }
    private static func isSafeAbsolutePath(_ path: String) -> Bool {
        guard path.hasPrefix("/"), !path.contains("\\"), !path.contains("/../"), !path.hasSuffix("/.."), !path.contains("//") else { return false }
        return URL(fileURLWithPath: path).standardizedFileURL.path == path
    }
}
