import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Descriptor-relative durable file primitives shared by lifecycle journals and transaction backups.
/// The final directory and file are never resolved through a symlink. On Apple platforms the
/// content barrier is F_FULLFSYNC; on non-Apple hosts fsync is used for regression tests only.
enum DurablePOSIXFile {
    /// iOS exposes `/var` as a root-level symlink to `/private/var`. The descriptor-based
    /// walker uses O_NOFOLLOW for every untrusted path component, so this OS-provided alias
    /// must be canonicalized before traversal. Other symlinks remain fail-closed.
    static func canonicalSystemPath(_ path: String) -> String {
        #if canImport(Darwin)
        if path == "/var" { return "/private/var" }
        if path.hasPrefix("/var/") {
            return "/private/var/" + path.dropFirst("/var/".count)
        }
        #endif
        return path
    }

    enum Failure: Error, LocalizedError {
        case invalidPath(String), system(String, Int32), invalidObject(String), tooLarge(String)
        var errorDescription: String? {
            switch self {
            case .invalidPath(let value): return "持久化文件路径无效：\(value)"
            case .system(let operation, let code): return "持久化文件操作失败（\(operation), errno=\(code)）"
            case .invalidObject(let value): return "持久化文件对象不符合安全要求：\(value)"
            case .tooLarge(let value): return "持久化文件超过读取上限：\(value)"
            }
        }
    }

    static func ensurePrivateDirectory(_ url: URL) throws {
        let fd = try openDirectoryChain(url.standardizedFileURL.path, create: true)
        defer { _ = close(fd) }
        var value = stat()
        guard fstat(fd, &value) == 0,
              (value.st_mode & S_IFMT) == S_IFDIR,
              (value.st_uid == geteuid() || geteuid() == 0) else {
            throw Failure.invalidObject(url.path)
        }
        guard fchmod(fd, mode_t(0o700)) == 0 else { throw Failure.system("chmod private directory", errno) }
        try syncDirectory(fd)
    }

    enum WriteStage: String, Sendable {
        case temporaryCreated, contentsSynchronized, beforeRename, afterRename, directorySynchronized
    }
    typealias FaultInjector = @Sendable (WriteStage) throws -> Void

    static func writeAtomically(_ data: Data, to url: URL, permissions: mode_t = 0o600,
                                faultInjector: FaultInjector? = nil) throws {
        let target = url.standardizedFileURL
        let parent = target.deletingLastPathComponent().path
        let leaf = target.lastPathComponent
        guard validLeaf(leaf) else { throw Failure.invalidPath(target.path) }
        let directoryFD = try openDirectoryChain(parent, create: false)
        defer { _ = close(directoryFD) }
        let temporary = ".\(leaf).im-\(UUID().uuidString).tmp"
        let fd = temporary.withCString { openat(directoryFD, $0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, permissions) }
        guard fd >= 0 else { throw Failure.system("create temporary", errno) }
        var keepTemporary = true
        try faultInjector?(.temporaryCreated)
        defer {
            _ = close(fd)
            if keepTemporary { _ = temporary.withCString { unlinkat(directoryFD, $0, 0) } }
        }
        guard fchmod(fd, permissions) == 0 else { throw Failure.system("fchmod temporary", errno) }
        try writeAll(data, fd: fd)
        try syncFile(fd)
        try faultInjector?(.contentsSynchronized)

        var existing = stat()
        let exists = leaf.withCString { fstatat(directoryFD, $0, &existing, AT_SYMLINK_NOFOLLOW) } == 0
        if exists {
            guard (existing.st_mode & S_IFMT) == S_IFREG, existing.st_nlink == 1,
                  (existing.st_uid == geteuid() || geteuid() == 0) else {
                throw Failure.invalidObject(target.path)
            }
        } else if errno != ENOENT {
            throw Failure.system("fstatat destination", errno)
        }
        try faultInjector?(.beforeRename)
        let renamed = temporary.withCString { source in leaf.withCString { destination in renameat(directoryFD, source, directoryFD, destination) } }
        guard renamed == 0 else { throw Failure.system("renameat durable file", errno) }
        keepTemporary = false
        try faultInjector?(.afterRename)
        try syncDirectory(directoryFD)
        try faultInjector?(.directorySynchronized)
    }

    static func read(_ url: URL, maximumBytes: Int = 16 * 1024 * 1024) throws -> Data? {
        let target = url.standardizedFileURL
        let leaf = target.lastPathComponent
        guard validLeaf(leaf) else { throw Failure.invalidPath(target.path) }
        let directoryFD = try openDirectoryChain(target.deletingLastPathComponent().path, create: false)
        defer { _ = close(directoryFD) }
        let fd = leaf.withCString { openat(directoryFD, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        if fd < 0 {
            if errno == ENOENT { return nil }
            throw Failure.system("openat journal", errno)
        }
        defer { _ = close(fd) }
        var value = stat()
        guard fstat(fd, &value) == 0 else { throw Failure.system("fstat journal", errno) }
        guard (value.st_mode & S_IFMT) == S_IFREG, value.st_nlink == 1,
              (value.st_uid == geteuid() || geteuid() == 0) else { throw Failure.invalidObject(target.path) }
        guard value.st_size >= 0, value.st_size <= maximumBytes else { throw Failure.tooLarge(target.path) }
        // Upgrade legacy P1 journal records (which may have inherited 0644) in-place while
        // the containing journal directory is private; new records are always created 0600.
        if (value.st_mode & mode_t(0o077)) != 0 {
            guard fchmod(fd, mode_t(0o600)) == 0 else { throw Failure.system("tighten journal permissions", errno) }
            try syncFile(fd)
            try syncDirectory(directoryFD)
        }
        return try readAll(fd, maximumBytes: maximumBytes)
    }

    static func publishExistingFileAtomically(_ temporaryURL: URL, to destinationURL: URL) throws {
        let temporary = temporaryURL.standardizedFileURL, destination = destinationURL.standardizedFileURL
        guard temporary.deletingLastPathComponent().path == destination.deletingLastPathComponent().path,
              validLeaf(temporary.lastPathComponent), validLeaf(destination.lastPathComponent) else { throw Failure.invalidPath(destination.path) }
        let directoryFD = try openDirectoryChain(destination.deletingLastPathComponent().path, create: false)
        defer { _ = close(directoryFD) }
        var sourceStat = stat()
        guard temporary.lastPathComponent.withCString({ fstatat(directoryFD, $0, &sourceStat, AT_SYMLINK_NOFOLLOW) }) == 0,
              (sourceStat.st_mode & S_IFMT) == S_IFREG, sourceStat.st_nlink == 1 else { throw Failure.invalidObject(temporary.path) }
        let sourceFD = temporary.lastPathComponent.withCString { openat(directoryFD, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC) }
        guard sourceFD >= 0 else { throw Failure.system("open backup snapshot", errno) }
        defer { _ = close(sourceFD) }
        guard fchmod(sourceFD, mode_t(0o600)) == 0 else { throw Failure.system("secure backup snapshot", errno) }
        try syncFile(sourceFD)
        var destinationStat = stat()
        let exists = destination.lastPathComponent.withCString { fstatat(directoryFD, $0, &destinationStat, AT_SYMLINK_NOFOLLOW) }
        if exists == 0 {
            guard (destinationStat.st_mode & S_IFMT) == S_IFREG, destinationStat.st_nlink == 1 else { throw Failure.invalidObject(destination.path) }
        } else if errno != ENOENT { throw Failure.system("stat backup destination", errno) }
        let result = temporary.lastPathComponent.withCString { src in destination.lastPathComponent.withCString { dst in renameat(directoryFD, src, directoryFD, dst) } }
        guard result == 0 else { throw Failure.system("publish backup snapshot", errno) }
        try syncDirectory(directoryFD)
    }

    /// Bounded descriptor-relative read for inventory artifacts. Ownership is intentionally
    /// not checked: deployed files may be owned by root or mobile. No symlink is followed.
    static func readInventoryArtifact(_ url: URL, maximumBytes: Int = 128 * 1024 * 1024) throws -> Data? {
        let target = url.standardizedFileURL
        guard target.path.hasPrefix("/"), maximumBytes > 0, validLeaf(target.lastPathComponent) else {
            throw Failure.invalidPath(target.path)
        }
        let directoryFD = try openDirectoryChain(target.deletingLastPathComponent().path, create: false)
        defer { _ = close(directoryFD) }
        let fd = target.lastPathComponent.withCString { openat(directoryFD, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) }
        if fd < 0 { if errno == ENOENT { return nil }; throw Failure.system("open inventory artifact", errno) }
        defer { _ = close(fd) }
        var before = stat()
        guard fstat(fd, &before) == 0 else { throw Failure.system("fstat inventory artifact", errno) }
        guard (before.st_mode & S_IFMT) == S_IFREG, before.st_nlink == 1,
              before.st_size >= 0, before.st_size <= maximumBytes else { throw Failure.invalidObject(target.path) }
        let data = try readAll(fd, maximumBytes: maximumBytes)
        var after = stat()
        guard fstat(fd, &after) == 0 else { throw Failure.system("fstat inventory artifact after read", errno) }
        #if canImport(Darwin)
        let stableTimes = before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec && before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec
        #else
        let stableTimes = before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec
        #endif
        guard before.st_dev == after.st_dev, before.st_ino == after.st_ino,
              before.st_size == after.st_size, stableTimes, Int64(data.count) == after.st_size else {
            throw Failure.invalidObject("inventory artifact changed while reading: \(target.path)")
        }
        return data
    }

    /// Bounded descriptor-relative prefix read for file identification. It avoids loading
    /// an entire dylib merely to inspect its four-byte Mach-O magic.
    static func readInventoryArtifactPrefix(_ url: URL, byteCount: Int) throws -> Data? {
        let target = url.standardizedFileURL
        guard target.path.hasPrefix("/"), byteCount > 0, validLeaf(target.lastPathComponent) else {
            throw Failure.invalidPath(target.path)
        }
        let directoryFD = try openDirectoryChain(target.deletingLastPathComponent().path, create: false)
        defer { _ = close(directoryFD) }
        let fd = target.lastPathComponent.withCString { openat(directoryFD, $0, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK) }
        if fd < 0 { if errno == ENOENT { return nil }; throw Failure.system("open inventory prefix", errno) }
        defer { _ = close(fd) }
        var before = stat()
        guard fstat(fd, &before) == 0 else { throw Failure.system("fstat inventory prefix", errno) }
        guard (before.st_mode & S_IFMT) == S_IFREG, before.st_nlink == 1, before.st_size >= 0 else {
            throw Failure.invalidObject(target.path)
        }
        let fileSize = Int(before.st_size)
        let wanted: Int = min(byteCount, fileSize)
        var bytes = [UInt8](repeating: 0, count: wanted)
        var offset = 0
        while offset < wanted {
            let count = bytes.withUnsafeMutableBytes { raw -> Int in
                #if canImport(Darwin)
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: offset), wanted - offset)
                #else
                guard let base = raw.baseAddress else { return -1 }
                return Glibc.read(fd, base.advanced(by: offset), wanted - offset)
                #endif
            }
            if count == 0 { break }
            if count < 0 { if errno == EINTR { continue }; throw Failure.system("read inventory prefix", errno) }
            offset += count
        }
        var after = stat()
        guard fstat(fd, &after) == 0 else { throw Failure.system("fstat inventory prefix after read", errno) }
        #if canImport(Darwin)
        let stableTimes = before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec && before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec && before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec && before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec
        #else
        let stableTimes = before.st_mtim.tv_sec == after.st_mtim.tv_sec && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec && before.st_ctim.tv_sec == after.st_ctim.tv_sec && before.st_ctim.tv_nsec == after.st_ctim.tv_nsec
        #endif
        guard before.st_dev == after.st_dev, before.st_ino == after.st_ino, before.st_size == after.st_size, stableTimes else {
            throw Failure.invalidObject("inventory prefix changed while reading: \(target.path)")
        }
        return Data(bytes.prefix(offset))
    }

    static func removeRegularFile(_ url: URL) throws {
        let target = url.standardizedFileURL
        guard target.path.hasPrefix("/"), validLeaf(target.lastPathComponent) else { throw Failure.invalidPath(target.path) }
        let directoryFD = try openDirectoryChain(target.deletingLastPathComponent().path, create: false)
        defer { _ = close(directoryFD) }
        var value = stat()
        let status = target.lastPathComponent.withCString { fstatat(directoryFD, $0, &value, AT_SYMLINK_NOFOLLOW) }
        if status != 0 { if errno == ENOENT { return }; throw Failure.system("fstatat remove file", errno) }
        guard (value.st_mode & S_IFMT) == S_IFREG, value.st_nlink == 1 else { throw Failure.invalidObject(target.path) }
        let result = target.lastPathComponent.withCString { unlinkat(directoryFD, $0, 0) }
        guard result == 0 else { throw Failure.system("unlinkat regular file", errno) }
        try syncDirectory(directoryFD)
    }

    static func listRegularFiles(in directory: URL, suffix: String) throws -> [String] {
        let fd = try openDirectoryChain(directory.standardizedFileURL.path, create: false)
        defer { _ = close(fd) }
        let streamFD = dup(fd)
        guard streamFD >= 0, let stream = fdopendir(streamFD) else {
            if streamFD >= 0 { _ = close(streamFD) }
            throw Failure.system("fdopendir", errno)
        }
        defer { _ = closedir(stream) }
        var names: [String] = []
        while let item = readdir(stream) {
            let name = withUnsafePointer(to: item.pointee.d_name) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: Int(NAME_MAX) + 1) { String(cString: $0) }
            }
            guard name != ".", name != "..", name.hasSuffix(suffix) else { continue }
            var value = stat()
            let result = name.withCString { fstatat(fd, $0, &value, AT_SYMLINK_NOFOLLOW) }
            guard result == 0 else { throw Failure.system("fstatat journal listing", errno) }
            guard (value.st_mode & S_IFMT) == S_IFREG, value.st_nlink == 1 else {
                throw Failure.invalidObject(name)
            }
            names.append(name)
        }
        return names.sorted()
    }

    private static func openDirectoryChain(_ rawPath: String, create: Bool) throws -> Int32 {
        guard rawPath.hasPrefix("/"), !rawPath.contains("\0"), !rawPath.contains("//") else { throw Failure.invalidPath(rawPath) }
        let path = canonicalSystemPath(rawPath)
        let components = path.split(separator: "/").map(String.init)
        var descriptor = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        guard descriptor >= 0 else { throw Failure.system("open root", errno) }
        for component in components {
            guard validLeaf(component), component != ".", component != ".." else {
                _ = close(descriptor); throw Failure.invalidPath(path)
            }
            var next = component.withCString { openat(descriptor, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
            if next < 0 && errno == ENOENT && create {
                let made = component.withCString { mkdirat(descriptor, $0, mode_t(0o700)) }
                if made != 0 && errno != EEXIST {
                    let code = errno; _ = close(descriptor); throw Failure.system("mkdirat directory \(component) in \(path)", code)
                }
                if made == 0 { try syncDirectory(descriptor) }
                next = component.withCString { openat(descriptor, $0, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC) }
            }
            if next < 0 {
                let code = errno; _ = close(descriptor)
                throw Failure.system("openat directory \(component) in \(path)", code)
            }
            _ = close(descriptor); descriptor = next
        }
        return descriptor
    }

    private static func validLeaf(_ value: String) -> Bool {
        !value.isEmpty && value != "." && value != ".." && !value.contains("/") && !value.contains("\0")
    }

    private static func writeAll(_ data: Data, fd: Int32) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let count = write(fd, base.advanced(by: offset), raw.count - offset)
                if count < 0 { if errno == EINTR { continue }; throw Failure.system("write", errno) }
                if count == 0 { throw Failure.system("short write", EIO) }
                offset += count
            }
        }
    }

    private static func readAll(_ fd: Int32, maximumBytes: Int) throws -> Data {
        var result = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1024)
        while true {
            let count = buffer.withUnsafeMutableBytes { raw -> Int in
                #if canImport(Darwin)
                return Darwin.read(fd, raw.baseAddress, raw.count)
                #else
                return Glibc.read(fd, raw.baseAddress, raw.count)
                #endif
            }
            if count == 0 { return result }
            if count < 0 { if errno == EINTR { continue }; throw Failure.system("read", errno) }
            guard result.count <= maximumBytes - count else { throw Failure.tooLarge("descriptor") }
            result.append(contentsOf: buffer[0..<count])
        }
    }

    private static func syncFile(_ fd: Int32) throws {
        #if canImport(Darwin)
        guard fcntl(fd, F_FULLFSYNC) == 0 else { throw Failure.system("F_FULLFSYNC", errno) }
        #else
        guard fsync(fd) == 0 else { throw Failure.system("fsync file", errno) }
        #endif
    }

    private static func syncDirectory(_ fd: Int32) throws {
        guard fsync(fd) == 0 else { throw Failure.system("fsync directory", errno) }
    }
}
