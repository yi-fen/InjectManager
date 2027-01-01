import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// The single, short-lived Persona 99 worker hosted by the InjectManager app executable.
/// Requests and responses live in the app's private temporary directory; destination
/// filesystem operations are performed only in this process using directory descriptors.
#if canImport(Darwin)
@_silgen_name("posix_spawnattr_set_persona_np")
private func im_worker_spawn_persona(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ persona: uid_t, _ flags: UInt32) -> Int32
@_silgen_name("posix_spawnattr_set_persona_uid_np")
private func im_worker_spawn_uid(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ uid: uid_t) -> Int32
@_silgen_name("posix_spawnattr_set_persona_gid_np")
private func im_worker_spawn_gid(_ attr: UnsafeMutablePointer<posix_spawnattr_t?>, _ gid: gid_t) -> Int32
#endif

public struct Persona99WorkerResponse: Codable {
    public let ok: Bool
    public let message: String?
    public let exists: Bool
    public let isDirectory: Bool
    public let isSymbolicLink: Bool
    public let commandStatus: Int32?
    public let commandOutput: String?
    public init(ok: Bool, message: String?, exists: Bool, isDirectory: Bool, isSymbolicLink: Bool,
                commandStatus: Int32? = nil, commandOutput: String? = nil) {
        self.ok = ok; self.message = message; self.exists = exists
        self.isDirectory = isDirectory; self.isSymbolicLink = isSymbolicLink
        self.commandStatus = commandStatus; self.commandOutput = commandOutput
    }
}

public enum Persona99WorkerEntrypoint {
    private static let marker = "--injectmanager-persona99-worker"

    @discardableResult
    public static func runIfRequested(arguments: [String] = CommandLine.arguments) -> Bool {
        guard arguments.count == 3, arguments[1] == marker else { return false }
        #if canImport(Darwin)
        let requestPath = arguments[2]
        let responsePath = requestPath + ".response"
        do {
            let requestData = try Worker.readPrivateRequest(requestPath)
            let request = try JSONDecoder().decode(Request.self, from: requestData)
            let response = try Worker.perform(request)
            try Worker.writePrivateResponse(JSONEncoder().encode(response), path: responsePath)
            _exit(0)
        } catch {
            // The response channel itself can fail (ownership/path/persona container). Keep a
            // second diagnostic channel through the spawned process's stderr so the parent can
            // report the original failure instead of only observing exit=70 and an empty file.
            let diagnostic = "Persona99 worker failure: \(error.localizedDescription)\n"
            diagnostic.withCString { pointer in
                _ = Darwin.write(STDERR_FILENO, pointer, Int(strlen(pointer)))
            }
            let response = Persona99WorkerResponse(ok: false, message: error.localizedDescription, exists: false, isDirectory: false, isSymbolicLink: false)
            try? Worker.writePrivateResponse(JSONEncoder().encode(response), path: responsePath)
            _exit(70)
        }
        #else
        return true
        #endif
    }

    #if canImport(Darwin)
    fileprivate struct Request: Codable {
        enum Operation: String, Codable { case inspect, read, install, replace, remove, command }
        let operation: Operation
        let destination: String
        let sourcePath: String?
        let resultPath: String?
        let expectedCurrentSHA256: String?
        let expectedNewSHA256: String?
        let commandName: String?
        let commandExecutable: String?
        let commandArguments: [String]?
        let allowNonzero: Bool?
    }

    /// Opens a pre-created caller-owned channel file without truncating it until its inode
    /// has been validated. O_NONBLOCK prevents a same-UID path swap to a FIFO from hanging
    /// the privileged worker; O_NOFOLLOW rejects symlinks; nlink/type/owner checks happen
    /// before ftruncate so a hard-link substitution cannot truncate an unrelated file.
    enum Persona99WorkerChannelFile {
        static func openForValidatedWrite(directoryFD: Int32, leaf: String) throws -> Int32 {
            var directoryStat = stat()
            guard fstat(directoryFD, &directoryStat) == 0,
                  (directoryStat.st_mode & S_IFMT) == S_IFDIR,
                  (directoryStat.st_mode & mode_t(0o077)) == 0 else {
                throw WorkerError.invalidPath("worker channel directory is not private")
            }
            let fd = leaf.withCString {
                openat(directoryFD, $0, O_WRONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
            }
            guard fd >= 0 else { throw WorkerError.system("open caller-owned worker channel", errno) }
            do {
                var fileStat = stat()
                guard fstat(fd, &fileStat) == 0,
                      (fileStat.st_mode & S_IFMT) == S_IFREG,
                      fileStat.st_nlink == 1,
                      fileStat.st_uid == directoryStat.st_uid,
                      fileStat.st_gid == directoryStat.st_gid,
                      (fileStat.st_mode & mode_t(0o077)) == 0 else {
                    throw WorkerError.invalidPath("worker channel file type/ownership/permissions mismatch")
                }
                // Only truncate after descriptor-based validation; never truncate a substituted
                // hard link before discovering that it does not belong to this channel.
                guard ftruncate(fd, 0) == 0 else {
                    throw WorkerError.system("truncate validated worker channel", errno)
                }
                let flags = fcntl(fd, F_GETFL)
                guard flags >= 0, fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) == 0 else {
                    throw WorkerError.system("configure validated worker channel", errno)
                }
                return fd
            } catch {
                close(fd)
                throw error
            }
        }
    }

    private enum WorkerError: Error, LocalizedError {
        case invalidPath(String), system(String, Int32), digestMismatch(String), unsupportedAtomicReplace
        var errorDescription: String? {
            switch self {
            case .invalidPath(let p): return "Persona99 worker 拒绝不安全路径：\(p)"
            case .system(let op, let e): return "Persona99 worker \(op) 失败（errno=\(e)）"
            case .digestMismatch(let s): return "Persona99 worker 摘要/CAS 校验失败：\(s)"
            case .unsupportedAtomicReplace: return "当前文件系统不支持 Darwin 原子交换，拒绝退化为非原子替换。"
            }
        }
    }

    private enum Worker {
        // The request/response channel is deliberately confined to a freshly-created 0700
        // directory. Even these control files are opened relative to pinned directory FDs.
        static func readPrivateRequest(_ path: String) throws -> Data {
            let (directoryFD, leaf) = try openParent(path)
            defer { close(directoryFD) }
            var directoryStat = stat()
            guard fstat(directoryFD, &directoryStat) == 0,
                  (directoryStat.st_mode & S_IFMT) == S_IFDIR,
                  (directoryStat.st_mode & mode_t(0o077)) == 0 else {
                throw WorkerError.invalidPath("worker request directory is not private")
            }
            let fd = try openRegular(directoryFD, leaf, flags: O_RDONLY)
            defer { close(fd) }
            var fileStat = stat()
            guard fstat(fd, &fileStat) == 0,
                  fileStat.st_size >= 0, fileStat.st_size <= 1_048_576,
                  fileStat.st_nlink == 1,
                  (fileStat.st_mode & mode_t(0o077)) == 0 else {
                throw WorkerError.invalidPath("worker request file metadata is invalid")
            }
            return try readAll(fd)
        }

        static func writePrivateResponse(_ data: Data, path: String) throws {
            let (directoryFD, leaf) = try openParent(path)
            defer { close(directoryFD) }
            // The unprivileged parent pre-creates this file. Validate its opened inode
            // before truncating; never let O_TRUNC act on a substituted hard link.
            let fd = try Persona99WorkerChannelFile.openForValidatedWrite(directoryFD: directoryFD, leaf: leaf)
            defer { close(fd) }
            try writeBytes(data, to: fd)
            try syncFile(fd)
            try syncDirectory(directoryFD)
        }

        static func perform(_ request: Request) throws -> Persona99WorkerResponse {
            guard geteuid() == 0, getegid() == 0 else {
                throw WorkerError.system("Persona99 UID/GID 验证", Int32(EPERM))
            }
            if request.operation == .command { return try performCommand(request) }
            let (parentFD, leaf) = try openParent(request.destination)
            defer { close(parentFD) }
            switch request.operation {
            case .inspect:
                var st = stat()
                let result = leaf.withCString { fstatat(parentFD, $0, &st, AT_SYMLINK_NOFOLLOW) }
                if result != 0 {
                    if errno == ENOENT { return Persona99WorkerResponse(ok: true, message: nil, exists: false, isDirectory: false, isSymbolicLink: false) }
                    throw WorkerError.system("fstatat", errno)
                }
                return Persona99WorkerResponse(ok: true, message: nil, exists: true,
                    isDirectory: (st.st_mode & S_IFMT) == S_IFDIR,
                    isSymbolicLink: (st.st_mode & S_IFMT) == S_IFLNK)
            case .read:
                let fd = try openRegular(parentFD, leaf, flags: O_RDONLY)
                defer { close(fd) }
                let bytes = try readAll(fd)
                guard let resultPath = request.resultPath else { throw WorkerError.invalidPath("missing resultPath") }
                try writePrivateResult(bytes, path: resultPath)
                return Persona99WorkerResponse(ok: true, message: nil, exists: true, isDirectory: false, isSymbolicLink: false)
            case .install:
                let bytes = try loadSource(request.sourcePath)
                guard SHA256Digest.hex(bytes) == request.expectedNewSHA256?.lowercased() else { throw WorkerError.digestMismatch("install source") }
                try publish(bytes, parentFD: parentFD, leaf: leaf, replace: false, expectedOld: nil)
                return Persona99WorkerResponse(ok: true, message: nil, exists: true, isDirectory: false, isSymbolicLink: false)
            case .replace:
                let bytes = try loadSource(request.sourcePath)
                guard SHA256Digest.hex(bytes) == request.expectedNewSHA256?.lowercased() else { throw WorkerError.digestMismatch("replacement source") }
                guard let old = request.expectedCurrentSHA256 else { throw WorkerError.digestMismatch("missing expected current digest") }
                try publish(bytes, parentFD: parentFD, leaf: leaf, replace: true, expectedOld: old.lowercased())
                return Persona99WorkerResponse(ok: true, message: nil, exists: true, isDirectory: false, isSymbolicLink: false)
            case .remove:
                guard let expected = request.expectedCurrentSHA256?.lowercased() else { throw WorkerError.digestMismatch("missing removal digest") }
                try removeMatching(parentFD: parentFD, leaf: leaf, expected: expected)
                return Persona99WorkerResponse(ok: true, message: nil, exists: false, isDirectory: false, isSymbolicLink: false)
            case .command:
                throw WorkerError.invalidPath("invalid command dispatch")
            }
        }

        /// DPKG and its read-only companion commands execute as children of this one
        /// Persona99 worker. The command name is allowlisted and the executable path is
        /// supplied by the trusted adapter after Bootstrap-root resolution.
        private static func performCommand(_ request: Request) throws -> Persona99WorkerResponse {
            let allowed: Set<String> = ["dpkg", "dpkg-deb", "dpkg-query"]
            guard let name = request.commandName, allowed.contains(name),
                  let executable = request.commandExecutable, executable.hasPrefix("/"),
                  URL(fileURLWithPath: executable).lastPathComponent == name,
                  let arguments = request.commandArguments,
                  !arguments.contains(where: { $0.contains("\0") }) else {
                throw WorkerError.invalidPath("command request failed allowlist validation")
            }
            var st = stat()
            guard executable.withCString({ lstat($0, &st) }) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG, (st.st_mode & 0o111) != 0,
                  st.st_uid == 0 else {
                throw WorkerError.invalidPath("command executable is not a root-owned regular executable")
            }
            var outputTemplate = FileManager.default.temporaryDirectory
                .appendingPathComponent("im-persona99-command-output-XXXXXX").path.utf8CString
            let outputFD = outputTemplate.withUnsafeMutableBufferPointer { b -> Int32 in
                guard let base = b.baseAddress else { return -1 }
                return mkstemp(base)
            }
            guard outputFD >= 0 else { throw WorkerError.system("create command output", errno) }
            guard let outputPath = outputTemplate.withUnsafeBufferPointer({ buffer -> String? in
                guard let base = buffer.baseAddress else { return nil }
                return String(cString: base)
            }) else { throw WorkerError.system("read command output path", EINVAL) }
            defer { close(outputFD); unlink(outputPath) }
            _ = fchmod(outputFD, mode_t(0o600))
            var actions: posix_spawn_file_actions_t?
            guard posix_spawn_file_actions_init(&actions) == 0 else { throw WorkerError.system("init command actions", errno) }
            defer { posix_spawn_file_actions_destroy(&actions) }
            guard posix_spawn_file_actions_adddup2(&actions, outputFD, STDOUT_FILENO) == 0,
                  posix_spawn_file_actions_adddup2(&actions, outputFD, STDERR_FILENO) == 0 else {
                throw WorkerError.system("redirect command output", errno)
            }
            var attributes: posix_spawnattr_t?
            guard posix_spawnattr_init(&attributes) == 0 else { throw WorkerError.system("init command attributes", errno) }
            defer { posix_spawnattr_destroy(&attributes) }
            guard posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP)) == 0,
                  posix_spawnattr_setpgroup(&attributes, 0) == 0 else {
                throw WorkerError.system("configure command process group", errno)
            }
            let strings = [executable] + arguments
            var argv = strings.map { strdup($0) } + [nil]
            defer { argv.forEach { if let item = $0 { free(item) } } }
            // Stable machine-readable dpkg-query diagnostics and deterministic tool output.
            var env = [strdup("PATH=/usr/bin:/bin:/usr/sbin:/sbin"), strdup("LC_ALL=C"), strdup("LANG=C"),
                       strdup("DISABLE_TWEAKS=1"), strdup("TMPDIR=/tmp"), nil]
            defer { env.forEach { if let item = $0 { free(item) } } }
            var pid: pid_t = 0
            let spawned = executable.withCString { path in argv.withUnsafeMutableBufferPointer { av in
                env.withUnsafeMutableBufferPointer { ev in
                    guard let argvBase = av.baseAddress, let envBase = ev.baseAddress else { return EINVAL }
                    return posix_spawn(&pid, path, &actions, &attributes, argvBase, envBase)
                }
            }}
            guard spawned == 0 else { throw WorkerError.system("spawn \(name)", spawned) }
            let timeout: UInt64 = name == "dpkg" ? 300 : 30
            let deadline = DispatchTime.now().uptimeNanoseconds + timeout * 1_000_000_000
            var status: Int32 = 0
            while true {
                let waited = waitpid(pid, &status, WNOHANG)
                if waited == pid { break }
                if waited < 0 && errno != EINTR { _ = kill(-pid, SIGKILL); throw WorkerError.system("wait \(name)", errno) }
                if DispatchTime.now().uptimeNanoseconds >= deadline {
                    _ = kill(-pid, SIGTERM); usleep(250_000); _ = kill(-pid, SIGKILL)
                    while waitpid(pid, &status, 0) < 0 && errno == EINTR {}
                    throw WorkerError.system("command timeout \(name)", Int32(ETIMEDOUT))
                }
                usleep(10_000)
            }
            _ = fsync(outputFD)
            guard lseek(outputFD, 0, SEEK_SET) >= 0 else { throw WorkerError.system("rewind command output", errno) }
            var output = Data(count: 65_537)
            let count = output.withUnsafeMutableBytes { read(outputFD, $0.baseAddress, $0.count) }
            if count < 0 { throw WorkerError.system("read command output", errno) }
            let truncated = count > 65_536
            output = output.prefix(min(count, 65_536))
            var text = String(decoding: output, as: UTF8.self)
            if truncated { text += "\n[output truncated: captured first 65536 bytes]" }
            let exitCode = (status & 0x7f) == 0 ? ((status >> 8) & 0xff) : 128 + (status & 0x7f)
            return Persona99WorkerResponse(ok: true, message: nil, exists: false, isDirectory: false, isSymbolicLink: false, commandStatus: exitCode, commandOutput: text)
        }

        private static func openParent(_ rawPath: String) throws -> (Int32, String) {
            guard rawPath.hasPrefix("/"), !rawPath.contains("\0"), !rawPath.contains("//") else { throw WorkerError.invalidPath(rawPath) }
            let path = DurablePOSIXFile.canonicalSystemPath(
                URL(fileURLWithPath: rawPath).standardizedFileURL.path
            )
            let parts = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().map(String.init)
            guard let leaf = parts.last, !leaf.isEmpty, leaf != ".", leaf != "..", !leaf.contains("/") else { throw WorkerError.invalidPath(path) }
            let parentComponents = parts.dropLast()
            let lexicalParent = parentComponents.isEmpty ? "/" : "/" + parentComponents.joined(separator: "/")

            // RootHide places a bootstrap-owned `var` symlink below its randomized jbroot.
            // The descriptor walker intentionally uses O_NOFOLLOW for the final leaf, but
            // intermediate OS/bootstrap aliases must be resolved before pinned traversal.
            let resolvedParent: String
            if lexicalParent == "/" {
                resolvedParent = "/"
            } else {
                guard let resolvedCString = lexicalParent.withCString({ realpath($0, nil) }) else {
                    throw WorkerError.system("resolve parent \(lexicalParent) for \(path)", errno)
                }
                resolvedParent = String(cString: resolvedCString)
                free(resolvedCString)
            }

            var fd = open(resolvedParent, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
            guard fd >= 0 else { throw WorkerError.system("open resolved parent \(resolvedParent) for \(path)", errno) }
            return (fd, leaf)
        }

        private static func openRegular(_ parent: Int32, _ name: String, flags: Int32) throws -> Int32 {
            let fd = name.withCString { openat(parent, $0, flags | O_NOFOLLOW | O_CLOEXEC) }
            guard fd >= 0 else { throw WorkerError.system("openat file", errno) }
            var st = stat()
            guard fstat(fd, &st) == 0 else { let e = errno; close(fd); throw WorkerError.system("fstat", e) }
            guard (st.st_mode & S_IFMT) == S_IFREG else { close(fd); throw WorkerError.invalidPath(name + " is not a regular file") }
            return fd
        }

        private static func readAll(_ fd: Int32) throws -> Data {
            var output = Data(), buffer = [UInt8](repeating: 0, count: 64 * 1024)
            while true {
                let count = buffer.withUnsafeMutableBytes { raw in
                    Darwin.read(fd, raw.baseAddress, raw.count)
                }
                if count == 0 { break }
                if count < 0 { if errno == EINTR { continue }; throw WorkerError.system("read", errno) }
                output.append(contentsOf: buffer[0..<count])
            }
            return output
        }

        private static func loadSource(_ path: String?) throws -> Data {
            guard let path else { throw WorkerError.invalidPath("missing source path") }
            let (parentFD, leaf) = try openParent(path)
            defer { close(parentFD) }
            let fd = try openRegular(parentFD, leaf, flags: O_RDONLY)
            defer { close(fd) }
            var st = stat()
            guard fstat(fd, &st) == 0, st.st_nlink == 1 else {
                throw WorkerError.invalidPath("source file metadata is invalid")
            }
            return try readAll(fd)
        }

        private static func syncFile(_ fd: Int32) throws {
            if fcntl(fd, F_FULLFSYNC) != 0 { throw WorkerError.system("F_FULLFSYNC", errno) }
        }
        private static func syncDirectory(_ fd: Int32) throws {
            if fsync(fd) != 0 { throw WorkerError.system("fsync parent directory", errno) }
        }
        private static func writeBytes(_ bytes: Data, to fd: Int32) throws {
            try bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var offset = 0
                while offset < raw.count {
                    let count = Darwin.write(fd, base.advanced(by: offset), raw.count - offset)
                    if count < 0 { if errno == EINTR { continue }; throw WorkerError.system("write", errno) }
                    if count == 0 { throw WorkerError.system("short write", EIO) }
                    offset += count
                }
            }
        }

        private static func publish(_ bytes: Data, parentFD: Int32, leaf: String, replace: Bool, expectedOld: String?) throws {
            // A previous attempt may have published this file and then failed during
            // readback verification. Retrying the same immutable install payload is safe
            // and must not turn RENAME_EXCL/EEXIST into a permanent half-installed state.
            if !replace {
                var existingStat = stat()
                let statResult = leaf.withCString {
                    fstatat(parentFD, $0, &existingStat, AT_SYMLINK_NOFOLLOW)
                }
                if statResult == 0 {
                    let existingFD = try openRegular(parentFD, leaf, flags: O_RDONLY)
                    let existingBytes: Data
                    do {
                        existingBytes = try readAll(existingFD)
                        close(existingFD)
                    } catch {
                        close(existingFD)
                        throw error
                    }
                    if existingBytes == bytes { return }
                } else if errno != ENOENT {
                    throw WorkerError.system("fstatat existing install destination", errno)
                }
            }

            let temp = ".injectmanager-\(UUID().uuidString).tmp"
            let tempFD = temp.withCString { openat(parentFD, $0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600)) }
            guard tempFD >= 0 else { throw WorkerError.system("create exclusive temporary", errno) }
            var tempExists = true
            defer { close(tempFD); if tempExists { _ = temp.withCString { unlinkat(parentFD, $0, 0) } } }
            try writeBytes(bytes, to: tempFD)
            guard fchown(tempFD, 0, 0) == 0 else { throw WorkerError.system("fchown", errno) }
            guard fchmod(tempFD, mode_t(0o644)) == 0 else { throw WorkerError.system("fchmod", errno) }
            try syncFile(tempFD)
            if replace {
                let oldFD = try openRegular(parentFD, leaf, flags: O_RDONLY)
                defer { close(oldFD) }
                let oldBytes = try readAll(oldFD)
                guard SHA256Digest.hex(oldBytes) == expectedOld else { throw WorkerError.digestMismatch("destination changed before atomic swap") }
                let swapResult = temp.withCString { t in leaf.withCString { d in renameatx_np(parentFD, t, parentFD, d, UInt32(RENAME_SWAP)) } }
                guard swapResult == 0 else {
                    if errno == ENOTSUP || errno == EINVAL || errno == ENOSYS { throw WorkerError.unsupportedAtomicReplace }
                    throw WorkerError.system("renameatx_np(RENAME_SWAP)", errno)
                }
                let displacedFD = try openRegular(parentFD, temp, flags: O_RDONLY)
                let displaced: Data
                do { displaced = try readAll(displacedFD); close(displacedFD) }
                catch { close(displacedFD); throw error }
                guard SHA256Digest.hex(displaced) == expectedOld else {
                    let reverted = temp.withCString { t in leaf.withCString { d in renameatx_np(parentFD, t, parentFD, d, UInt32(RENAME_SWAP)) } }
                    if reverted == 0 {
                        try syncDirectory(parentFD)
                        throw WorkerError.digestMismatch("displaced destination identity changed; swap reverted")
                    }
                    tempExists = false
                    throw WorkerError.system("destination changed during swap; old file retained at \(temp)", errno)
                }
                // The displaced old file is now a recovery copy. Never let defer delete it
                // if the directory durability barrier fails.
                tempExists = false
                do { try syncDirectory(parentFD) }
                catch {
                    let reverted = temp.withCString { t in leaf.withCString { d in renameatx_np(parentFD, t, parentFD, d, UInt32(RENAME_SWAP)) } }
                    if reverted == 0 {
                        tempExists = true
                        try? syncDirectory(parentFD)
                        throw WorkerError.system("parent directory sync failed; atomic swap was reverted", errno)
                    }
                    throw WorkerError.system("parent directory sync failed; new file is visible and old file is retained at \(temp)", errno)
                }
                // The new file is durably published. Failure to remove the old backup
                // is cleanup-only; leave it for recovery rather than reporting a failed write.
                if temp.withCString({ unlinkat(parentFD, $0, 0) }) == 0 { try? syncDirectory(parentFD) }
            } else {
                let result = temp.withCString { t in leaf.withCString { d in renameatx_np(parentFD, t, parentFD, d, UInt32(RENAME_EXCL)) } }
                guard result == 0 else {
                    if errno == EEXIST { throw WorkerError.system("destination already exists", EEXIST) }
                    throw WorkerError.system("renameatx_np(RENAME_EXCL)", errno)
                }
                tempExists = false
                do { try syncDirectory(parentFD) }
                catch {
                    let rollbackName = ".injectmanager-rollback-\(UUID().uuidString)"
                    let rollback = leaf.withCString { current in rollbackName.withCString { backup in renameatx_np(parentFD, current, parentFD, backup, UInt32(RENAME_EXCL)) } }
                    if rollback == 0 {
                        _ = rollbackName.withCString { unlinkat(parentFD, $0, 0) }
                        try? syncDirectory(parentFD)
                        throw WorkerError.system("directory sync failed; newly installed file was withdrawn", errno)
                    }
                    throw WorkerError.system("directory sync failed and rollback failed; published file remains at destination", errno)
                }
            }
        }

        private static func removeMatching(parentFD: Int32, leaf: String, expected: String) throws {
            let quarantine = ".injectmanager-remove-\(UUID().uuidString)"
            let moved = leaf.withCString { source in quarantine.withCString { target in renameatx_np(parentFD, source, parentFD, target, UInt32(RENAME_EXCL)) } }
            if moved != 0 { if errno == ENOENT { return }; throw WorkerError.system("quarantine target", errno) }
            do {
                try syncDirectory(parentFD)
                let fd = try openRegular(parentFD, quarantine, flags: O_RDONLY)
                let bytes: Data
                do { bytes = try readAll(fd); close(fd) }
                catch { close(fd); throw error }
                guard SHA256Digest.hex(bytes) == expected else {
                    let restored = quarantine.withCString { q in leaf.withCString { d in renameatx_np(parentFD, q, parentFD, d, UInt32(RENAME_EXCL)) } }
                    if restored != 0 { throw WorkerError.system("restore quarantined target", errno) }
                    try syncDirectory(parentFD)
                    throw WorkerError.digestMismatch("quarantined target changed; restored")
                }
                guard quarantine.withCString({ unlinkat(parentFD, $0, 0) }) == 0 else { throw WorkerError.system("unlink quarantined target", errno) }
                try syncDirectory(parentFD)
            } catch {
                var st = stat()
                if quarantine.withCString({ fstatat(parentFD, $0, &st, AT_SYMLINK_NOFOLLOW) }) == 0 {
                    _ = quarantine.withCString { q in leaf.withCString { d in renameatx_np(parentFD, q, parentFD, d, UInt32(RENAME_EXCL)) } }
                }
                throw error
            }
        }

        private static func writePrivateResult(_ data: Data, path: String) throws {
            let (parentFD, leaf) = try openParent(path)
            defer { close(parentFD) }
            let fd = try Persona99WorkerChannelFile.openForValidatedWrite(directoryFD: parentFD, leaf: leaf)
            defer { close(fd) }
            try writeBytes(data, to: fd)
            try syncFile(fd)
            try syncDirectory(parentFD)
        }

    }
    #endif

    #if canImport(Darwin)
    /// Executes one operation by re-spawning the current app executable under Persona 99.
    /// This is a transient worker, not an installed helper, daemon, or IPC service.
    public static func execute(operation: String, destination: URL, source: URL? = nil,
                                result: URL? = nil, expectedCurrent: String? = nil,
                                expectedNew: String? = nil) throws -> Persona99WorkerResponse {
        try executeRequest(operation: operation, destination: destination.path, source: source?.path,
                           result: result?.path, expectedCurrent: expectedCurrent, expectedNew: expectedNew)
    }

    public static func executeCommand(name: String, executable: String, arguments: [String], allowNonzero: Bool) throws -> Persona99WorkerResponse {
        try executeRequest(operation: "command", destination: "/", commandName: name,
                           commandExecutable: executable, commandArguments: arguments, allowNonzero: allowNonzero)
    }

    private static func executeRequest(operation: String, destination: String, source: String? = nil,
                                       result: String? = nil, expectedCurrent: String? = nil,
                                       expectedNew: String? = nil, commandName: String? = nil,
                                       commandExecutable: String? = nil, commandArguments: [String]? = nil,
                                       allowNonzero: Bool? = nil) throws -> Persona99WorkerResponse {
        var directoryTemplate = FileManager.default.temporaryDirectory
            .appendingPathComponent("im-persona99-worker-XXXXXX", isDirectory: true).path.utf8CString
        let directoryPath = directoryTemplate.withUnsafeMutableBufferPointer { buffer -> String? in
            guard let base = buffer.baseAddress, mkdtemp(base) != nil else { return nil }
            return String(cString: base)
        }
        guard let directoryPath else { throw FileMutationError.commandFailed("创建 Persona99 Worker 私有目录失败：\(errno)") }
        let privateDirectory = URL(fileURLWithPath: directoryPath, isDirectory: true)
        defer { try? FileManager.default.removeItem(at: privateDirectory) }
        guard chmod(directoryPath, mode_t(0o700)) == 0 else { throw FileMutationError.commandFailed("设置 Worker 私有目录权限失败：\(errno)") }
        let requestURL = privateDirectory.appendingPathComponent("request.json")
        let responseURL = requestURL.appendingPathExtension("response")
        func createCallerOwnedChannelFile(_ url: URL) throws {
            let fd = url.path.withCString { open($0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600)) }
            guard fd >= 0 else { throw FileMutationError.commandFailed("创建 Worker 通信文件失败：\(errno)") }
            defer { close(fd) }
            guard fchmod(fd, mode_t(0o600)) == 0, fcntl(fd, F_FULLFSYNC) == 0 else {
                throw FileMutationError.commandFailed("同步 Worker 通信文件失败：\(errno)")
            }
        }
        try createCallerOwnedChannelFile(responseURL)
        if operation == "read", let result {
            try createCallerOwnedChannelFile(URL(fileURLWithPath: result))
        }
        guard let op = Request.Operation(rawValue: operation) else {
            throw FileMutationError.invalidDestination("未知 Persona99 操作：\(operation)")
        }
        let request = Request(operation: op, destination: destination, sourcePath: source,
                              resultPath: result, expectedCurrentSHA256: expectedCurrent,
                              expectedNewSHA256: expectedNew, commandName: commandName,
                              commandExecutable: commandExecutable, commandArguments: commandArguments,
                              allowNonzero: allowNonzero)
        let requestData = try JSONEncoder().encode(request)
        let requestFD = requestURL.path.withCString { open($0, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600)) }
        guard requestFD >= 0 else { throw FileMutationError.commandFailed("创建 Worker 请求文件失败：\(errno)") }
        defer { close(requestFD) }
        try requestData.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let count = Darwin.write(requestFD, base.advanced(by: offset), raw.count - offset)
                if count < 0 { if errno == EINTR { continue }; throw FileMutationError.commandFailed("写入 Worker 请求失败：\(errno)") }
                if count == 0 { throw FileMutationError.commandFailed("Worker 请求短写。") }
                offset += count
            }
        }
        guard fchmod(requestFD, mode_t(0o600)) == 0, fcntl(requestFD, F_FULLFSYNC) == 0 else {
            throw FileMutationError.commandFailed("同步 Worker 请求失败：\(errno)")
        }
        guard let executablePath = Bundle.main.executablePath else {
            throw FileMutationError.privilegeUnavailable("无法定位 InjectManager 当前可执行文件。")
        }
        var attributes: posix_spawnattr_t?
        guard posix_spawnattr_init(&attributes) == 0 else { throw FileMutationError.privilegeUnavailable("无法初始化 Persona99 Worker 属性。") }
        defer { posix_spawnattr_destroy(&attributes) }

        var fileActions: posix_spawn_file_actions_t?
        guard posix_spawn_file_actions_init(&fileActions) == 0 else { throw FileMutationError.privilegeUnavailable("无法初始化 Persona99 Worker 文件动作。") }
        defer { posix_spawn_file_actions_destroy(&fileActions) }
        var stderrPipe: [Int32] = [-1, -1]
        guard pipe(&stderrPipe) == 0 else { throw FileMutationError.commandFailed("创建 Worker 诊断管道失败：\(errno)") }
        defer {
            if stderrPipe[0] >= 0 { close(stderrPipe[0]) }
            if stderrPipe[1] >= 0 { close(stderrPipe[1]) }
        }
        posix_spawn_file_actions_addclose(&fileActions, stderrPipe[0])
        posix_spawn_file_actions_adddup2(&fileActions, stderrPipe[1], STDERR_FILENO)
        posix_spawn_file_actions_addclose(&fileActions, stderrPipe[1])

        let a = im_worker_spawn_persona(&attributes, 99, 1)
        let b = im_worker_spawn_uid(&attributes, 0)
        let c = im_worker_spawn_gid(&attributes, 0)
        let d = posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_SETPGROUP))
        let e = posix_spawnattr_setpgroup(&attributes, 0)
        guard [a,b,c,d,e].allSatisfy({ $0 == 0 }) else { throw FileMutationError.privilegeUnavailable("Persona99 Worker 属性初始化失败：\([a,b,c,d,e])") }
        var argv = [strdup(executablePath), strdup("--injectmanager-persona99-worker"), strdup(requestURL.path), nil]
        defer { argv.forEach { if let item = $0 { free(item) } } }
        var env = [strdup("PATH=/usr/bin:/bin:/usr/sbin:/sbin"), strdup("LC_ALL=C"), strdup("LANG=C"),
                   strdup("DISABLE_TWEAKS=1"), strdup("TMPDIR=/tmp"), nil]
        defer { env.forEach { if let item = $0 { free(item) } } }
        var pid: pid_t = 0
        let spawned = executablePath.withCString { executableCString in
            argv.withUnsafeMutableBufferPointer { av in
                env.withUnsafeMutableBufferPointer { ev in
                    guard let argvBase = av.baseAddress, let envBase = ev.baseAddress else { return EINVAL }
                    return posix_spawn(&pid, executableCString, &fileActions, &attributes, argvBase, envBase)
                }
            }
        }
        if stderrPipe[1] >= 0 { close(stderrPipe[1]); stderrPipe[1] = -1 }
        guard spawned == 0 else {
            let reason = String(cString: strerror(spawned))
            let entitlementHint = spawned == EPERM
                ? "；请确认 DEB 使用对应 scheme 的签名模板，且 ldid 实际嵌入 com.apple.private.persona-mgmt"
                : ""
            throw FileMutationError.privilegeUnavailable("无法启动 Persona99 Worker（\(spawned) \(reason)）\(entitlementHint)。")
        }
        let workerBudget: UInt64 = operation == "command" ? 310_000_000_000 : 300_000_000_000
        let deadline = DispatchTime.now().uptimeNanoseconds + workerBudget
        var status: Int32 = 0
        while true {
            let result = waitpid(pid, &status, WNOHANG)
            if result == pid { break }
            if result < 0 && errno != EINTR { _ = kill(-pid, SIGKILL); throw FileMutationError.commandFailed("等待 Persona99 Worker 失败：\(errno)") }
            if DispatchTime.now().uptimeNanoseconds >= deadline { _ = kill(-pid, SIGTERM); usleep(250_000); _ = kill(-pid, SIGKILL); _ = waitpid(pid, &status, 0); throw FileMutationError.commandTimedOut("Persona99 Worker 超时。") }
            usleep(5_000)
        }
        let terminationSignal = status & 0x7f
        let exitCode = (status >> 8) & 0xff
        let waitSummary = "exit=\(exitCode), signal=\(terminationSignal), rawStatus=\(status)"

        var stderrData = Data()
        if stderrPipe[0] >= 0 {
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stderrData.count < 16_384 {
                let readCount = buffer.withUnsafeMutableBytes { raw in
                    Darwin.read(stderrPipe[0], raw.baseAddress, raw.count)
                }
                if readCount == 0 { break }
                if readCount < 0 {
                    if errno == EINTR { continue }
                    break
                }
                stderrData.append(contentsOf: buffer[0..<readCount])
            }
        }
        let stderrText = String(decoding: stderrData, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let stderrSuffix = stderrText.isEmpty ? "" : "\nWorker 诊断：\(stderrText.suffix(1_200))"

        let responseData: Data
        do {
            responseData = try Data(contentsOf: responseURL)
        } catch {
            throw FileMutationError.commandFailed("Persona99 Worker 响应文件不可读（op=\(operation), \(waitSummary), destination=\(destination)）：\(error.localizedDescription)\(stderrSuffix)")
        }
        guard !responseData.isEmpty else {
            throw FileMutationError.commandFailed("Persona99 Worker 未写入响应（op=\(operation), \(waitSummary), destination=\(destination)）。\(stderrSuffix)")
        }
        let response: Persona99WorkerResponse
        do {
            response = try JSONDecoder().decode(Persona99WorkerResponse.self, from: responseData)
        } catch {
            let textPreview = String(data: responseData.prefix(800), encoding: .utf8)
                ?? responseData.prefix(128).map { String(format: "%02x", $0) }.joined()
            throw FileMutationError.commandFailed("Persona99 Worker 响应格式错误（op=\(operation), \(waitSummary), bytes=\(responseData.count), destination=\(destination)）：\(error.localizedDescription)；原始响应：\(textPreview)\(stderrSuffix)")
        }
        guard response.ok, terminationSignal == 0, exitCode == 0 else {
            let message = response.message ?? "Persona99 Worker 异常退出（\(waitSummary)）。"
            throw FileMutationError.commandFailed(message + stderrSuffix)
        }
        return response
    }
    #else
    public static func execute(operation: String, destination: URL, source: URL? = nil,
                                result: URL? = nil, expectedCurrent: String? = nil,
                                expectedNew: String? = nil) throws -> Persona99WorkerResponse {
        throw FileMutationError.privilegeUnavailable("Persona99 descriptor worker 仅支持 Darwin。")
    }
    public static func executeCommand(name: String, executable: String, arguments: [String], allowNonzero: Bool) throws -> Persona99WorkerResponse {
        throw FileMutationError.privilegeUnavailable("Persona99 命令 Worker 仅支持 Darwin。")
    }
    #endif
}

/// Shared privileged execution facade consumed by Application use cases across E1–E9.
/// The facade deliberately exposes one request path rather than per-capability workers.
public enum Persona99ExecutionCore {
    public static func execute(operation: String, destination: URL, source: URL? = nil,
                                result: URL? = nil, expectedCurrent: String? = nil,
                                expectedNew: String? = nil) throws -> Persona99WorkerResponse {
        try Persona99WorkerEntrypoint.execute(operation: operation, destination: destination,
            source: source, result: result, expectedCurrent: expectedCurrent, expectedNew: expectedNew)
    }
    public static func executeCommand(name: String, executable: String, arguments: [String], allowNonzero: Bool = false) throws -> Persona99WorkerResponse {
        try Persona99WorkerEntrypoint.executeCommand(name: name, executable: executable, arguments: arguments, allowNonzero: allowNonzero)
    }
}
