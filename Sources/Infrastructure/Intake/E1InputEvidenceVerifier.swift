import Foundation

/// Revalidates the persisted E1 handoff immediately before semantic analysis.
/// The in-memory manifest alone is not authority: its on-disk copy and every staged byte
/// must still match the manifest's canonical evidence digest.
public enum E1InputEvidenceVerifier {
    public static func verify(_ intake: E1InputIntakeResult) throws {
        guard intake.manifest.installJobIdentifier == intake.job.id.rawValue else { throw E1InputIntakeError.hashMismatch }
        try verifyPersisted(stagedDirectory: intake.stagedDirectory, manifest: intake.manifest)
    }

    /// The exact same verifier is used by live analysis and restart projection recovery.
    public static func verifyPersisted(stagedDirectory: URL, manifest: E1InputBatchManifest) throws {
        guard manifest.schemaVersion == 3, manifest.hasValidEvidenceDigest(),
              !manifest.files.isEmpty else { throw E1InputIntakeError.hashMismatch }

        let rootValues = try stagedDirectory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard rootValues.isDirectory == true, rootValues.isSymbolicLink != true else {
            throw E1InputIntakeError.invalid(stagedDirectory.lastPathComponent)
        }
        let manifestURL = stagedDirectory.appendingPathComponent("input-manifest.plist")
        let manifestValues = try manifestURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard manifestValues.isRegularFile == true, manifestValues.isSymbolicLink != true,
              let manifestSize = manifestValues.fileSize, manifestSize > 0, manifestSize <= 16 * 1024 * 1024 else {
            throw E1InputIntakeError.hashMismatch
        }
        let persisted = try PropertyListDecoder().decode(E1InputBatchManifest.self, from: Data(contentsOf: manifestURL))
        guard persisted == manifest, persisted.hasValidEvidenceDigest() else { throw E1InputIntakeError.hashMismatch }

        var seen = Set<String>()
        var totalBytes: UInt64 = 0
        var totalEntries = 0
        guard manifest.files.count <= 20_000 else { throw E1InputIntakeError.tooManyEntries }
        for file in manifest.files {
            guard file.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
                  file.byteCount <= 4 * 1024 * 1024 * 1024,
                  let representedEntries = file.entryCount, representedEntries > 0 else { throw E1InputIntakeError.hashMismatch }
            let (nextBytes, byteOverflow) = totalBytes.addingReportingOverflow(file.byteCount)
            let (nextEntries, entryOverflow) = totalEntries.addingReportingOverflow(representedEntries)
            guard !byteOverflow, nextBytes <= 4 * 1024 * 1024 * 1024,
                  !entryOverflow, nextEntries <= 20_000 else { throw E1InputIntakeError.sizeLimit }
            totalBytes = nextBytes
            totalEntries = nextEntries
            guard validTopLevelName(file.relativePath) else { throw E1InputIntakeError.invalid(file.relativePath) }
            let collision = file.relativePath.precomposedStringWithCanonicalMapping.lowercased(with: Locale(identifier: "en_US_POSIX"))
            guard seen.insert(collision).inserted else { throw E1InputIntakeError.invalid(file.relativePath) }
            let url = stagedDirectory.appendingPathComponent(file.relativePath)
            let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else { throw E1InputIntakeError.invalid(file.relativePath) }
            if file.kind == .directory || file.kind == .applicationBundle || file.kind == .frameworkBundle || file.kind == .bundleDirectory {
                guard values.isDirectory == true,
                      file.directoryEvidenceSHA256?.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else { throw E1InputIntakeError.hashMismatch }
                let evidence = try directoryEvidence(url)
                guard evidence.digest == file.sha256, evidence.digest == file.directoryEvidenceSHA256,
                      evidence.bytes == file.byteCount, evidence.entries == file.entryCount else {
                    throw E1InputIntakeError.hashMismatch
                }
            } else {
                guard values.isRegularFile == true, file.byteCount <= 2 * 1024 * 1024 * 1024 else { throw E1InputIntakeError.hashMismatch }
                let digest = try SHA256Digest.fileHex(at: url)
                guard digest.digest == file.sha256, digest.byteCount == file.byteCount,
                      file.entryCount == 1 else { throw E1InputIntakeError.hashMismatch }
            }
        }
    }

    private static func directoryEvidence(_ root: URL) throws -> (digest: String, bytes: UInt64, entries: Int) {
        var enumerationError: Error?
        guard let enumerator = FileManager.default.enumerator(at: root,
            includingPropertiesForKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey], options: [],
            errorHandler: { _, error in enumerationError = error; return false }) else {
            throw E1InputIntakeError.invalid(root.lastPathComponent)
        }
        var records = ["D\t."]
        var bytes: UInt64 = 0
        var entries = 1
        while let item = enumerator.nextObject() as? URL {
            entries += 1
            let values = try item.resourceValues(forKeys: [.isRegularFileKey, .isDirectoryKey, .isSymbolicLinkKey])
            guard values.isSymbolicLink != true else { throw E1InputIntakeError.unsafeDirectory(item.path) }
            let prefix = root.path.hasSuffix("/") ? root.path : root.path + "/"
            guard item.path.hasPrefix(prefix) else { throw E1InputIntakeError.unsafeDirectory(item.path) }
            let relative = String(item.path.dropFirst(prefix.count))
            guard validRelativePath(relative) else { throw E1InputIntakeError.unsafeDirectory(relative) }
            if values.isDirectory == true {
                records.append("D\t\(relative.precomposedStringWithCanonicalMapping)")
            } else if values.isRegularFile == true {
                let digest = try SHA256Digest.fileHex(at: item)
                let (next, overflow) = bytes.addingReportingOverflow(digest.byteCount)
                guard !overflow else { throw E1InputIntakeError.sizeLimit }
                bytes = next
                records.append("F\t\(relative.precomposedStringWithCanonicalMapping)\t\(digest.byteCount)\t\(digest.digest)")
            } else { throw E1InputIntakeError.invalid(relative) }
        }
        if let enumerationError { throw E1InputIntakeError.directoryEnumerationFailed(enumerationError.localizedDescription) }
        return (SHA256Digest.hex(Data(records.sorted().joined(separator: "\n").utf8)), bytes, entries)
    }

    private static func validTopLevelName(_ value: String) -> Bool {
        !value.isEmpty && !value.contains("/") && !value.contains("\\") && value != "." && value != ".."
    }
    private static func validRelativePath(_ value: String) -> Bool {
        guard !value.isEmpty, !value.hasPrefix("/"), !value.contains("\\"), !value.contains("\0"), !value.contains(":" ) else { return false }
        return value.split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
    }
}
