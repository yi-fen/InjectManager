import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
import InjectManagerArchiveBridgeC

public protocol RepositoryDataFetching: Sendable {
    func fetch(_ url: URL, maximumBytes: Int) async throws -> Data
}
public struct URLSessionRepositoryDataFetcher: RepositoryDataFetching, Sendable {
    public init() {}
    public func fetch(_ url: URL, maximumBytes: Int) async throws -> Data {
        guard maximumBytes > 0, ["https", "http"].contains(url.scheme?.lowercased() ?? ""), url.host != nil,
              url.user == nil, url.password == nil else { throw RepositoryRefreshError.invalidURL }
        var request = URLRequest(url: url)
        request.timeoutInterval = 60
        request.cachePolicy = .reloadIgnoringLocalCacheData
        return try await BoundedRepositoryDataTask(maximumBytes: maximumBytes).fetch(request)
    }
}

/// A delegate-backed data task enforces the byte budget while the response is arriving,
/// rather than downloading an unbounded file and checking its size afterwards.
private final class BoundedRepositoryDataTask: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let maximumBytes: Int
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Data, Error>?
    private var buffer = Data()
    private var response: URLResponse?
    private var requestURL: URL?
    private var session: URLSession?
    private var finished = false

    init(maximumBytes: Int) { self.maximumBytes = maximumBytes }

    func fetch(_ request: URLRequest) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            self.continuation = continuation
            self.requestURL = request.url
            lock.unlock()
            let configuration = URLSessionConfiguration.ephemeral
            configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
            let session = URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
            lock.lock(); self.session = session; lock.unlock()
            session.dataTask(with: request).resume()
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        lock.lock(); let original = requestURL; lock.unlock()
        guard let original, let target = request.url, Self.sameOrigin(original, target) else {
            completionHandler(nil)
            finish(.failure(RepositoryRefreshError.invalidURL))
            return
        }
        completionHandler(request)
    }

    private static func sameOrigin(_ lhs: URL, _ rhs: URL) -> Bool {
        func normalizedPort(_ url: URL) -> Int? {
            if let port = url.port { return port }
            switch url.scheme?.lowercased() { case "https": return 443; case "http": return 80; default: return nil }
        }
        return lhs.scheme?.lowercased() == rhs.scheme?.lowercased() &&
            lhs.host?.lowercased() == rhs.host?.lowercased() && normalizedPort(lhs) == normalizedPort(rhs)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        if response.expectedContentLength > Int64(maximumBytes) {
            completionHandler(.cancel)
            finish(.failure(RepositoryRefreshError.responseTooLarge))
            return
        }
        if let http = response as? HTTPURLResponse, !(200..<300).contains(http.statusCode) {
            completionHandler(.cancel)
            finish(.failure(RepositoryRefreshError.responseStatus(http.statusCode)))
            return
        }
        lock.lock(); self.response = response; lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let exceeds = buffer.count > maximumBytes - data.count
        if !exceeds { buffer.append(data) }
        lock.unlock()
        if exceeds {
            dataTask.cancel()
            finish(.failure(RepositoryRefreshError.responseTooLarge))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            lock.lock(); let alreadyFinished = finished; lock.unlock()
            if !alreadyFinished { finish(.failure(RepositoryRefreshError.network(error.localizedDescription))) }
            return
        }
        lock.lock(); let response = self.response; let data = buffer; lock.unlock()
        guard let http = response as? HTTPURLResponse else { finish(.failure(RepositoryRefreshError.network("HTTP 响应无效"))); return }
        lock.lock(); let origin = requestURL; lock.unlock()
        if let finalURL = http.url, let origin, !Self.sameOrigin(finalURL, origin) {
            finish(.failure(RepositoryRefreshError.invalidURL)); return
        }
        guard (200..<300).contains(http.statusCode) else { finish(.failure(RepositoryRefreshError.responseStatus(http.statusCode))); return }
        guard !data.isEmpty else { finish(.failure(RepositoryRefreshError.network("服务器返回空响应"))); return }
        finish(.success(data))
    }

    private func finish(_ result: Result<Data, Error>) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let continuation = self.continuation
        self.continuation = nil
        let session = self.session
        self.session = nil
        lock.unlock()
        session?.finishTasksAndInvalidate()
        continuation?.resume(with: result)
    }
}

public protocol RepositorySignatureVerifying: Sendable {
    func verify(inRelease: Data, keyringURL: URL) throws -> String
    func verifyDetached(release: Data, signature: Data, keyringURL: URL) throws -> String
}

public extension RepositorySignatureVerifying {
    func verifyDetached(release: Data, signature: Data, keyringURL: URL) throws -> String {
        throw RepositoryRefreshError.invalidSignature
    }
}

public struct UnavailableRepositorySignatureVerifier: RepositorySignatureVerifying, Sendable {
    public init() {}
    public func verify(inRelease: Data, keyringURL: URL) throws -> String { throw RepositoryRefreshError.missingGPGV }
    public func verifyDetached(release: Data, signature: Data, keyringURL: URL) throws -> String { throw RepositoryRefreshError.missingGPGV }
}

public struct GPGVRepositorySignatureVerifier: RepositorySignatureVerifying, Sendable {
    public let executableURL: URL
    public init(executableURL: URL) { self.executableURL = executableURL }
    public func verify(inRelease: Data, keyringURL: URL) throws -> String {
        try verifyDocument(signature: inRelease, signed: nil, keyringURL: keyringURL)
    }

    public func verifyDetached(release: Data, signature: Data, keyringURL: URL) throws -> String {
        try verifyDocument(signature: signature, signed: release, keyringURL: keyringURL)
    }

    private func verifyDocument(signature: Data, signed: Data?, keyringURL: URL) throws -> String {
        guard executableURL.isFileURL, FileManager.default.isExecutableFile(atPath: executableURL.path) else {
            throw RepositoryRefreshError.missingGPGV
        }
        let attributes = try? FileManager.default.attributesOfItem(atPath: keyringURL.path)
        guard keyringURL.isFileURL, attributes?[.type] as? FileAttributeType == .typeRegular,
              (attributes?[.size] as? NSNumber)?.intValue ?? 0 > 0 else { throw RepositoryRefreshError.invalidKeyring }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("IM-APT-Verify-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: directory) }
        let signatureURL = directory.appendingPathComponent(signed == nil ? "InRelease" : "Release.gpg")
        try signature.write(to: signatureURL, options: .atomic)
        let signedURL = directory.appendingPathComponent("Release")
        if let signed { try signed.write(to: signedURL, options: .atomic) }
        var fingerprint = [CChar](repeating: 0, count: 129)
        let status = executableURL.path.withCString { exe in
            keyringURL.path.withCString { keyring in
                directory.path.withCString { homedir in
                    signatureURL.path.withCString { signaturePath in
                        if signed == nil {
                            return fingerprint.withUnsafeMutableBufferPointer { buffer in
                                im_verify_openpgp_signature_fingerprint(exe, keyring, homedir, signaturePath, nil, buffer.baseAddress, buffer.count)
                            }
                        }
                        return signedURL.path.withCString { releasePath in
                            fingerprint.withUnsafeMutableBufferPointer { buffer in
                                im_verify_openpgp_signature_fingerprint(exe, keyring, homedir, signaturePath, releasePath, buffer.baseAddress, buffer.count)
                            }
                        }
                    }
                }
            }
        }
        guard status == 0 else { throw RepositoryRefreshError.invalidSignature }
        return String(cString: fingerprint)
    }

}

public struct RepositoryIndexRefreshResult: Sendable {
    public let repositoryID: UUID
    public let release: RepositoryReleaseMetadata
    public let packages: [RepositoryPackageRecord]
    public let indexPath: String
    public let refreshedAt: Date
    public let keyringSHA256: String
    public let releaseSHA256: String
    public let signerFingerprint: String
}

/// E9 verified APT index refresh. No package is installed and remote records remain separate from E8 inventory.
public struct RepositoryIndexRefreshService: Sendable {
    private let fetcher: any RepositoryDataFetching
    private let verifier: any RepositorySignatureVerifying
    private let releaseParser = RepositoryReleaseMetadataParser()
    private let indexParser = RepositoryPackagesIndexParser()
    private let maximumReleaseBytes = 8 * 1024 * 1024
    private let maximumIndexBytes = 128 * 1024 * 1024
    private let maximumExpandedBytes = 512 * 1024 * 1024

    public init(fetcher: any RepositoryDataFetching = URLSessionRepositoryDataFetcher(),
                verifier: any RepositorySignatureVerifying) {
        self.fetcher = fetcher; self.verifier = verifier
    }

    public func refresh(_ repository: RepositoryRecord, architecture: String? = nil) async throws -> RepositoryIndexRefreshResult {
        guard repository.isEnabled, let base = URL(string: repository.baseURL), base.host != nil,
              base.user == nil, base.password == nil, base.query == nil, base.fragment == nil,
              ["https", "http"].contains(base.scheme?.lowercased() ?? "") else { throw RepositoryRefreshError.invalidURL }
        let suite = repository.distribution.trimmingCharacters(in: .whitespacesAndNewlines)
        let releaseDirectory: URL
        if suite.isEmpty { releaseDirectory = base }
        else {
            guard !suite.hasPrefix("/"), !suite.contains("\\"), !suite.split(separator: "/").contains(".."),
                  suite.range(of: "^[A-Za-z0-9._+/-]+$", options: .regularExpression) != nil else { throw RepositoryRefreshError.invalidURL }
            releaseDirectory = suite.split(separator: "/").reduce(base.appendingPathComponent("dists", isDirectory: true)) {
                $0.appendingPathComponent(String($1), isDirectory: true)
            }
        }
        guard let keyringPath = repository.trustedKeyringPath?.trimmingCharacters(in: .whitespacesAndNewlines), !keyringPath.isEmpty else {
            throw RepositoryRefreshError.missingTrustKey
        }
        guard let configuredFingerprint = repository.trustedKeyFingerprint?.trimmingCharacters(in: .whitespacesAndNewlines).uppercased(),
              configuredFingerprint.range(of: "^(?:[A-F0-9]{40}|[A-F0-9]{64})$", options: .regularExpression) != nil else {
            throw RepositoryRefreshError.missingTrustFingerprint
        }
        let sourceKeyringURL = URL(fileURLWithPath: keyringPath).standardizedFileURL
        guard sourceKeyringURL.isFileURL else { throw RepositoryRefreshError.invalidKeyring }
        // Descriptor-based O_NOFOLLOW read: the verifier consumes exactly the bytes
        // hashed here, not a path that could be swapped between preflight and copy.
        var keyringBytes: UnsafeMutablePointer<UInt8>?
        var keyringLength = 0
        let readStatus = sourceKeyringURL.path.withCString { im_read_regular_file_nofollow($0, 16 * 1024 * 1024, &keyringBytes, &keyringLength) }
        guard readStatus == 0, let keyringBytes, keyringLength > 0 else { throw RepositoryRefreshError.invalidKeyring }
        let keyringData = Data(bytes: keyringBytes, count: keyringLength)
        im_decompress_free(keyringBytes)
        let keyringDigest = SHA256Digest.hex(keyringData)
        if let stored = repository.keyringSHA256, stored != keyringDigest { throw RepositoryRefreshError.invalidKeyring }
        let keyringSnapshotDirectory = FileManager.default.temporaryDirectory.appendingPathComponent("IM-APT-Keyring-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: keyringSnapshotDirectory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: keyringSnapshotDirectory) }
        let keyringURL = keyringSnapshotDirectory.appendingPathComponent("trusted.gpg")
        try keyringData.write(to: keyringURL, options: .atomic)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: keyringURL.path)
        let release: RepositoryReleaseMetadata
        var verifiedSignerFingerprint: String?
        do {
            let inRelease = try await fetcher.fetch(releaseDirectory.appendingPathComponent("InRelease"), maximumBytes: maximumReleaseBytes)
            let signer = try verifier.verify(inRelease: inRelease, keyringURL: keyringURL).uppercased()
            guard signer == configuredFingerprint else { throw RepositoryRefreshError.invalidSignerFingerprint }
            verifiedSignerFingerprint = signer
            release = try releaseParser.parse(inRelease, clearSigned: true)
        } catch RepositoryRefreshError.responseStatus(404) {
            let plainRelease = try await fetcher.fetch(releaseDirectory.appendingPathComponent("Release"), maximumBytes: maximumReleaseBytes)
            let signature = try await fetcher.fetch(releaseDirectory.appendingPathComponent("Release.gpg"), maximumBytes: 1024 * 1024)
            let signer = try verifier.verifyDetached(release: plainRelease, signature: signature, keyringURL: keyringURL).uppercased()
            guard signer == configuredFingerprint else { throw RepositoryRefreshError.invalidSignerFingerprint }
            verifiedSignerFingerprint = signer
            release = try releaseParser.parse(plainRelease, clearSigned: false)
        }
        if !suite.isEmpty {
            let releaseSuites = [release.fields["suite"], release.fields["codename"]].compactMap { $0 }
            guard !releaseSuites.isEmpty else { throw RepositoryRefreshError.invalidRelease }
            if !releaseSuites.contains(suite) { throw RepositoryRefreshError.invalidRelease }
            guard release.fields["components"] != nil, release.fields["architectures"] != nil else {
                throw RepositoryRefreshError.invalidRelease
            }
        }
        if let releaseComponents = release.fields["components"] {
            let available = Set(releaseComponents.split(whereSeparator: \.isWhitespace).map(String.init))
            guard !repository.components.isEmpty, Set(repository.components).count == repository.components.count,
                  repository.components.allSatisfy({ available.contains($0) }) else { throw RepositoryRefreshError.noPackagesIndex }
        }
        if let architecture, let releaseArchitectures = release.fields["architectures"] {
            let available = Set(releaseArchitectures.split(whereSeparator: \.isWhitespace).map(String.init))
            let aliases: [String]
            switch architecture {
            case "arm64e": aliases = ["arm64e", "arm64", "iphoneos-arm64"]
            case "arm64", "iphoneos-arm64": aliases = ["arm64", "iphoneos-arm64"]
            case "arm", "iphoneos-arm": aliases = ["arm", "iphoneos-arm"]
            default: aliases = [architecture]
            }
            if !available.contains("all") && !aliases.contains(where: { available.contains($0) }) { throw RepositoryRefreshError.noPackagesIndex }
        }
        let indexes = try release.preferredPackagesIndexes(architecture: architecture, distribution: suite, components: repository.components)
        let indexRoot: URL
        if suite.isEmpty { indexRoot = base }
        else {
            let normalizedSuite = suite.split(separator: "/", omittingEmptySubsequences: false)
            guard !suite.hasPrefix("/"), !suite.contains("\\"), !normalizedSuite.contains(".."),
                  suite.range(of: "^[A-Za-z0-9._+/-]+$", options: .regularExpression) != nil else { throw RepositoryRefreshError.invalidURL }
            indexRoot = suite.split(separator: "/").reduce(base.appendingPathComponent("dists", isDirectory: true)) {
                $0.appendingPathComponent(String($1), isDirectory: true)
            }
        }
        var packages: [RepositoryPackageRecord] = []
        var seen = Set<String>()
        var indexPaths: [String] = []
        for index in indexes {
            let normalized = index.path.hasPrefix("./") ? String(index.path.dropFirst(2)) : index.path
            guard !normalized.hasPrefix("/"), !normalized.contains("\\"), !normalized.split(separator: "/").contains(".."),
                  normalized.range(of: "^[A-Za-z0-9._+~/-]+$", options: .regularExpression) != nil,
                  let directoryBase = URL(string: indexRoot.absoluteString.hasSuffix("/") ? indexRoot.absoluteString : indexRoot.absoluteString + "/"),
                  let indexURL = URL(string: normalized, relativeTo: directoryBase)?.absoluteURL,
                  indexURL.host?.lowercased() == base.host?.lowercased(), indexURL.scheme == base.scheme,
                  indexURL.path.hasPrefix(directoryBase.path) else { throw RepositoryRefreshError.invalidURL }
            let compressed: Data
            let byHashURL = indexURL.deletingLastPathComponent()
                .appendingPathComponent("by-hash", isDirectory: true)
                .appendingPathComponent("SHA256", isDirectory: true)
                .appendingPathComponent(index.sha256)
            do {
                compressed = try await fetcher.fetch(byHashURL, maximumBytes: maximumIndexBytes)
            } catch RepositoryRefreshError.responseStatus(404) {
                compressed = try await fetcher.fetch(indexURL, maximumBytes: maximumIndexBytes)
            }
            guard Int64(compressed.count) == index.size, SHA256Digest.hex(compressed) == index.sha256 else {
                throw RepositoryRefreshError.checksumMismatch
            }
            let plain = try decompress(compressed, filename: index.path)
            let parsed = try indexParser.parse(plain, repository: repository, component: index.component, trust: .authenticated)
            for package in parsed {
                let key = package.id
                if seen.insert(key).inserted { packages.append(package) }
                else if let existing = packages.first(where: { $0.id == key }), existing != package {
                    throw RepositoryRefreshError.invalidIndex
                }
            }
            indexPaths.append(index.path)
        }
        // Detect key replacement during network/signature/index processing. The caller's
        // generation-guarded commit will additionally reject concurrent repository edits.
        var finalKeyringBytes: UnsafeMutablePointer<UInt8>?
        var finalKeyringLength = 0
        let finalRead = sourceKeyringURL.path.withCString { im_read_regular_file_nofollow($0, 16 * 1024 * 1024, &finalKeyringBytes, &finalKeyringLength) }
        guard finalRead == 0, let finalKeyringBytes else { throw RepositoryRefreshError.keyringChanged }
        let finalKeyringDigest = SHA256Digest.hex(Data(bytes: finalKeyringBytes, count: finalKeyringLength))
        im_decompress_free(finalKeyringBytes)
        guard finalKeyringDigest == keyringDigest else { throw RepositoryRefreshError.keyringChanged }
        guard let verifiedSignerFingerprint else { throw RepositoryRefreshError.invalidSignature }
        return .init(repositoryID: repository.id, release: release, packages: packages,
                     indexPath: indexPaths.joined(separator: ";"), refreshedAt: .now,
                     keyringSHA256: keyringDigest, releaseSHA256: SHA256Digest.hex(release.signedContent),
                     signerFingerprint: verifiedSignerFingerprint)
    }

    private func decompress(_ data: Data, filename: String) throws -> Data {
        let ext = URL(fileURLWithPath: filename).pathExtension.lowercased()
        let format: Int32
        switch ext {
        case "": format = 0
        case "gz": format = 1
        case "xz": format = 2
        case "zst": format = 3
        case "bz2": format = 4
        case "lzma": format = 5
        default: throw RepositoryRefreshError.decompressionFailed
        }
        var output: UnsafeMutablePointer<UInt8>?
        var outputSize = 0
        let status = data.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return im_deb_decompress(base, data.count, format, maximumExpandedBytes, &output, &outputSize)
        }
        guard status == 0, let output else { throw RepositoryRefreshError.decompressionFailed }
        defer { im_decompress_free(output) }
        return Data(bytes: output, count: outputSize)
    }
}
