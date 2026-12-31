import Foundation
import InjectManagerArchiveBridgeC

/// E1 generic intake. Every accepted input is copied into a private immutable staging batch
/// before semantic analysis. Source paths are never treated as durable evidence by themselves.
public struct E1InputIntakeService: Sendable {
    private let stagingRoot: URL
    private let jobs: InstallJobOrchestrator
    private let publisher: BusinessDataRepositoryPublisherAdapter?
    private let maximumSingleFileBytes: UInt64 = 2 * 1024 * 1024 * 1024
    private let maximumBatchBytes: UInt64 = 4 * 1024 * 1024 * 1024
    private let maximumEntries = 20_000

    public init(stagingRoot: URL, jobs: InstallJobOrchestrator, publisher: BusinessDataRepositoryPublisherAdapter? = nil) {
        self.stagingRoot = stagingRoot
        self.jobs = jobs
        self.publisher = publisher
    }

    public func accept(_ urls: [URL], suggestedTargetBundleIdentifier: String?,
                       operation: InstallJobOperation = .importPackage,
                       repositorySourceProvenance: E1RepositorySourceProvenance? = nil) async throws -> E1InputIntakeResult {
        guard !urls.isEmpty else { throw E1InputIntakeError.emptySelection }
        let target = suggestedTargetBundleIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if let target, !Self.validBundleID(target) {
            throw E1InputIntakeError.unsupported("建议目标 APP Bundle ID 格式无效。")
        }

        // A false startAccessing result is not itself a denial: sandbox-local URLs may not
        // require an extension. Actual coordinated descriptor-based reads decide access.
        var acquiredScopes: [URL] = []
        for url in urls where Self.startAccess(url) { acquiredScopes.append(url) }
        defer { acquiredScopes.forEach(Self.stopAccess) }

        let job = try await jobs.create(operation: operation)
        let acceptedJob = try await jobs.apply(.inputIdentified, to: job.id)
        let batchID = UUID().uuidString.lowercased()
        let directory = stagingRoot.appendingPathComponent(batchID, isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            var used = Set<String>()
            var files: [E1StagedInputFile] = []
            var totalBytes: UInt64 = 0
            var entryCount = 0

            for (index, selectedURL) in urls.enumerated() {
                let staged = try Self.coordinateRead(selectedURL) { source in
                    try stageOne(source: source, index: index, batchDirectory: directory,
                                 usedNames: &used, remainingBytes: maximumBatchBytes - totalBytes,
                                 remainingEntries: maximumEntries - entryCount)
                }
                let (nextBytes, byteOverflow) = totalBytes.addingReportingOverflow(staged.byteCount)
                let (nextEntries, entryOverflow) = entryCount.addingReportingOverflow(staged.entryCount)
                guard !byteOverflow, nextBytes <= maximumBatchBytes else { throw E1InputIntakeError.sizeLimit }
                guard !entryOverflow, nextEntries <= maximumEntries else { throw E1InputIntakeError.tooManyEntries }
                totalBytes = nextBytes
                entryCount = nextEntries
                files.append(staged.file)
            }

            guard !files.isEmpty else { throw E1InputIntakeError.emptySelection }
            if let remote = repositorySourceProvenance {
                guard files.count == 1, let file = files.first,
                      file.sha256.caseInsensitiveCompare(remote.sha256) == .orderedSame,
                      file.byteCount == UInt64(max(0, remote.size)) else { throw E1InputIntakeError.hashMismatch }
            }
            let manifest = E1InputBatchManifest(batchIdentifier: batchID,
                installJobIdentifier: acceptedJob.id.rawValue,
                suggestedTargetBundleIdentifier: target, files: files,
                repositorySourceProvenance: repositorySourceProvenance)
            guard manifest.hasValidEvidenceDigest() else { throw E1InputIntakeError.hashMismatch }
            let encoder = PropertyListEncoder()
            encoder.outputFormat = .binary
            let manifestData = try encoder.encode(manifest)
            let manifestURL = directory.appendingPathComponent("input-manifest.plist")
            try manifestData.write(to: manifestURL, options: .atomic)
            let readBack = try Data(contentsOf: manifestURL)
            guard SHA256Digest.hex(readBack) == SHA256Digest.hex(manifestData) else {
                throw E1InputIntakeError.hashMismatch
            }
            if let publisher {
                let revision = UInt64(max(1, manifest.acceptedAt.timeIntervalSince1970 * 1_000))
                try await publisher.publish(kind: .inputIdentity, entityID: manifest.batchIdentifier,
                    revision: revision, value: manifest, sourceRecordIDs: [manifest.installJobIdentifier],
                    correlationID: manifest.batchIdentifier, updatedAt: manifest.acceptedAt)
                try await publisher.publish(kind: .payloadExtraction, entityID: manifest.batchIdentifier,
                    revision: revision, value: manifest.files, sourceRecordIDs: [manifest.installJobIdentifier],
                    correlationID: manifest.batchIdentifier, updatedAt: manifest.acceptedAt)
            }
            return E1InputIntakeResult(job: acceptedJob, manifest: manifest, stagedDirectory: directory)
        } catch {
            try? FileManager.default.removeItem(at: directory)
            _ = try? await jobs.apply(.failed(code: "E1_INPUT_STAGING_FAILED"), to: acceptedJob.id)
            throw error
        }
    }

    /// Replays valid staged E1 manifests after a process restart. The staging manifest remains
    /// the E1 authority; the shared database is only a rebuildable cross-domain projection.
    public func republishAcceptedManifests() async throws {
        guard let publisher else { return }
        let fm = FileManager.default
        guard let entries = try? fm.contentsOfDirectory(at: stagingRoot,
            includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles]) else { return }
        for directory in entries {
            let values = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
            guard values.isDirectory == true, values.isSymbolicLink != true else { continue }
            let manifestURL = directory.appendingPathComponent("input-manifest.plist")
            let manifestValues = try manifestURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
            guard manifestValues.isRegularFile == true, manifestValues.isSymbolicLink != true,
                  let size = manifestValues.fileSize, size > 0, size <= 16 * 1024 * 1024,
                  let data = try? Data(contentsOf: manifestURL),
                  let manifest = try? PropertyListDecoder().decode(E1InputBatchManifest.self, from: data),
                  manifest.batchIdentifier == directory.lastPathComponent else { continue }
            do {
                try E1InputEvidenceVerifier.verifyPersisted(stagedDirectory: directory, manifest: manifest)
            } catch {
                // A corrupt/incomplete staging tree is not republished as accepted evidence.
                continue
            }
            let revision = UInt64(max(1, manifest.acceptedAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .inputIdentity, entityID: manifest.batchIdentifier,
                revision: revision, value: manifest, sourceRecordIDs: [manifest.installJobIdentifier],
                correlationID: manifest.batchIdentifier, updatedAt: manifest.acceptedAt)
            try await publisher.publish(kind: .payloadExtraction, entityID: manifest.batchIdentifier,
                revision: revision, value: manifest.files, sourceRecordIDs: [manifest.installJobIdentifier],
                correlationID: manifest.batchIdentifier, updatedAt: manifest.acceptedAt)
            let analysisURL = directory.appendingPathComponent("e1-analysis.plist")
            if let analysisData = try? Data(contentsOf: analysisURL),
               let analysis = try? PropertyListDecoder().decode(E1PackageAnalysisResult.self, from: analysisData),
               analysis.batchIdentifier == manifest.batchIdentifier,
               analysis.inputManifestDigest == manifest.evidenceDigest {
                let analysisRevision = UInt64(max(1, analysis.inputs.isEmpty ? revision : revision + 1))
                try await publisher.publish(kind: .inputAnalysis, entityID: manifest.batchIdentifier,
                    revision: analysisRevision, value: analysis,
                    sourceRecordIDs: [manifest.batchIdentifier, manifest.installJobIdentifier],
                    correlationID: manifest.batchIdentifier, updatedAt: Date())
            }
        }
    }

    private func stageOne(source: URL, index: Int, batchDirectory: URL, usedNames: inout Set<String>,
                          remainingBytes: UInt64, remainingEntries: Int) throws -> (file: E1StagedInputFile, byteCount: UInt64, entryCount: Int) {
        let values = try source.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
        guard values.isSymbolicLink != true else { throw E1InputIntakeError.invalid(source.lastPathComponent) }
        let name = Self.uniqueName(source.lastPathComponent, used: &usedNames, fallback: "input-\(index + 1)")
        let destination = batchDirectory.appendingPathComponent(name, isDirectory: values.isDirectory == true)

        if values.isDirectory == true {
            let metrics = try Self.copyDirectorySafely(source: source, destination: destination,
                maximumEntries: remainingEntries, maximumBytes: min(remainingBytes, maximumSingleFileBytes * UInt64(max(1, remainingEntries))))
            let evidence = try Self.directoryEvidence(destination)
            let file = E1StagedInputFile(originalName: source.lastPathComponent, relativePath: name,
                kind: Self.directoryKind(source), byteCount: metrics.bytes, sha256: evidence.digest,
                entryCount: metrics.entries, directoryEvidenceSHA256: evidence.digest)
            return (file, metrics.bytes, metrics.entries)
        }

        guard values.isRegularFile == true else { throw E1InputIntakeError.invalid(source.lastPathComponent) }
        let rc = source.path.withCString { sourcePath in
            destination.path.withCString { destinationPath in
                im_copy_regular_file_nofollow(sourcePath, destinationPath, Int(min(maximumSingleFileBytes, remainingBytes)))
            }
        }
        guard rc == 0 else {
            if rc == -70 { throw E1InputIntakeError.sizeLimit }
            throw E1InputIntakeError.invalid(source.lastPathComponent)
        }
        let digest = try SHA256Digest.fileHex(at: destination)
        guard digest.byteCount > 0, digest.byteCount <= maximumSingleFileBytes,
              digest.byteCount <= remainingBytes else { throw E1InputIntakeError.sizeLimit }
        let file = E1StagedInputFile(originalName: source.lastPathComponent, relativePath: name,
            kind: try classify(destination), byteCount: digest.byteCount, sha256: digest.digest,
            entryCount: 1, directoryEvidenceSHA256: nil)
        return (file, digest.byteCount, 1)
    }

    private func classify(_ url: URL) throws -> E1InputKind {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true else {
            throw E1InputIntakeError.invalid(url.lastPathComponent)
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        let prefix = try handle.read(upToCount: 32) ?? Data()
        if prefix.starts(with: Data("!<arch>\n".utf8)) { return .deb }
        if url.pathExtension.lowercased() == "deb" { return .unverifiedDEB }
        if prefix.starts(with: [0x50,0x4b,0x03,0x04]) || prefix.starts(with: [0x50,0x4b,0x05,0x06]) || prefix.starts(with: [0x50,0x4b,0x07,0x08]) { return .zip }
        if Self.isDyldCache(prefix) { return .dyldSharedCache }
        if BinaryFileMagic.isMachO(prefix) { return url.pathExtension.lowercased() == "dylib" ? .dylib : .machO }
        if url.pathExtension.lowercased() == "plist",
           let size = (try? url.resourceValues(forKeys: [.fileSizeKey]))?.fileSize,
           size <= 4 * 1024 * 1024, let data = try? Data(contentsOf: url),
           (try? PropertyListSerialization.propertyList(from: data, options: [], format: nil)) != nil {
            return E1FilterPlistInspector.inspect(data).isValidFilter ? .filterPlist : .propertyList
        }
        if ["tar", "gz", "tgz", "xz", "bz2", "zst", "7z", "rar"].contains(url.pathExtension.lowercased()) { return .genericArchive }
        return .unknown
    }

    private static func copyDirectorySafely(source: URL, destination: URL, maximumEntries: Int,
                                            maximumBytes: UInt64) throws -> (entries: Int, bytes: UInt64) {
        guard maximumEntries > 0 else { throw E1InputIntakeError.tooManyEntries }
        let fm = FileManager.default
        try fm.createDirectory(at: destination, withIntermediateDirectories: false,
                               attributes: [.posixPermissions: 0o700])
        let sourceRootDescriptor = source.path.withCString { im_open_directory_nofollow($0) }
        guard sourceRootDescriptor >= 0 else { throw E1InputIntakeError.unsafeDirectory(source.path) }
        defer { im_close_descriptor(sourceRootDescriptor) }
        var enumerationError: Error?
        guard let enumerator = fm.enumerator(at: source,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey, .fileSizeKey],
            options: [], errorHandler: { _, error in enumerationError = error; return false }) else {
            throw E1InputIntakeError.invalid(source.lastPathComponent)
        }
        var count = 1 // the selected directory root is itself an evidence entry
        var bytes: UInt64 = 0
        var normalizedPaths = Set<String>()
        while let item = enumerator.nextObject() as? URL {
            count += 1
            guard count <= maximumEntries else { throw E1InputIntakeError.tooManyEntries }
            let values = try item.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
            let prefix = source.path.hasSuffix("/") ? source.path : source.path + "/"
            guard item.path.hasPrefix(prefix) else { throw E1InputIntakeError.unsafeDirectory(item.path) }
            let relative = String(item.path.dropFirst(prefix.count))
            guard Self.validRelativePath(relative), values.isSymbolicLink != true else {
                throw E1InputIntakeError.unsafeDirectory(item.path)
            }
            let collisionKey = relative.precomposedStringWithCanonicalMapping.lowercased(with: Locale(identifier: "en_US_POSIX"))
            guard normalizedPaths.insert(collisionKey).inserted else { throw E1InputIntakeError.unsafeDirectory(relative) }
            let target = destination.appendingPathComponent(relative)
            if values.isDirectory == true {
                try fm.createDirectory(at: target, withIntermediateDirectories: false,
                                       attributes: [.posixPermissions: 0o700])
            } else if values.isRegularFile == true {
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true,
                                       attributes: [.posixPermissions: 0o700])
                let remaining = maximumBytes > bytes ? maximumBytes - bytes : 0
                let maxAllowed = min(remaining, 2 * 1024 * 1024 * 1024)
                let rc = relative.withCString { relativePath in
                    target.path.withCString { destinationPath in
                        im_copy_regular_file_at(sourceRootDescriptor, relativePath, destinationPath, Int(maxAllowed))
                    }
                }
                guard rc == 0 else {
                    if rc == -70 { throw E1InputIntakeError.sizeLimit }
                    throw E1InputIntakeError.unsafeDirectory(relative)
                }
                let digest = try SHA256Digest.fileHex(at: target)
                let (next, overflow) = bytes.addingReportingOverflow(digest.byteCount)
                guard !overflow, next <= maximumBytes else { throw E1InputIntakeError.sizeLimit }
                bytes = next
            } else {
                throw E1InputIntakeError.invalid(relative)
            }
        }
        if let enumerationError {
            throw E1InputIntakeError.directoryEnumerationFailed(enumerationError.localizedDescription)
        }
        return (count, bytes)
    }

    private static func directoryEvidence(_ root: URL) throws -> (digest: String, entries: Int) {
        var enumerationError: Error?
        guard let enumerator = FileManager.default.enumerator(at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey], options: [],
            errorHandler: { _, error in enumerationError = error; return false }) else {
            throw E1InputIntakeError.invalid(root.lastPathComponent)
        }
        var records: [String] = ["D\t."]
        var count = 1 // include the selected directory root, including an empty root
        while let item = enumerator.nextObject() as? URL {
            count += 1
            let values = try item.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else { throw E1InputIntakeError.unsafeDirectory(item.path) }
            let relative = String(item.path.dropFirst(root.path.hasSuffix("/") ? root.path.count : root.path.count + 1))
            guard validRelativePath(relative) else { throw E1InputIntakeError.unsafeDirectory(relative) }
            if values.isDirectory == true {
                records.append("D\t\(relative.precomposedStringWithCanonicalMapping)")
            } else if values.isRegularFile == true {
                let digest = try SHA256Digest.fileHex(at: item)
                records.append("F\t\(relative.precomposedStringWithCanonicalMapping)\t\(digest.byteCount)\t\(digest.digest)")
            } else { throw E1InputIntakeError.invalid(relative) }
        }
        if let enumerationError { throw E1InputIntakeError.directoryEnumerationFailed(enumerationError.localizedDescription) }
        return (SHA256Digest.hex(Data(records.sorted().joined(separator: "\n").utf8)), count)
    }

    private static func validRelativePath(_ path: String) -> Bool {
        guard !path.isEmpty, !path.hasPrefix("/"), !path.contains("\\"), !path.contains("\0"), !path.contains(":" ) else { return false }
        return path.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }
    private static func isDyldCache(_ data: Data) -> Bool {
        data.count >= 8 && String(data: data.prefix(8), encoding: .ascii)?.hasPrefix("dyld_v1") == true
    }
    private static func validBundleID(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") } }
    }
    private static func startAccess(_ url: URL) -> Bool {
        #if os(Linux)
        return false
        #else
        return url.startAccessingSecurityScopedResource()
        #endif
    }
    private static func stopAccess(_ url: URL) {
        #if !os(Linux)
        url.stopAccessingSecurityScopedResource()
        #endif
    }
    private static func coordinateRead<T>(_ url: URL, body: (URL) throws -> T) throws -> T {
        #if os(iOS) || os(macOS)
        var coordinationError: NSError?
        var result: Result<T, Error>?
        NSFileCoordinator(filePresenter: nil).coordinate(readingItemAt: url, options: [], error: &coordinationError) { coordinatedURL in
            result = Result { try body(coordinatedURL) }
        }
        if let coordinationError { throw coordinationError }
        guard let result else { throw E1InputIntakeError.inaccessible(url.lastPathComponent) }
        return try result.get()
        #else
        return try body(url)
        #endif
    }
    private static func directoryKind(_ url: URL) -> E1InputKind {
        switch url.pathExtension.lowercased() {
        case "app": return .applicationBundle
        case "framework": return .frameworkBundle
        case "bundle", "appex", "xcframework": return .bundleDirectory
        default: return .directory
        }
    }
    private static func uniqueName(_ original: String, used: inout Set<String>, fallback: String) -> String {
        let name = original.replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "\\", with: "_")
        let base = name.isEmpty ? fallback : name
        if used.insert(base.lowercased()).inserted { return base }
        let url = URL(fileURLWithPath: base); var index = 2
        while true {
            let candidate = url.pathExtension.isEmpty ? "\(base)-\(index)" : "\(url.deletingPathExtension().lastPathComponent)-\(index).\(url.pathExtension)"
            if used.insert(candidate.lowercased()).inserted { return candidate }
            index += 1
        }
    }
}
