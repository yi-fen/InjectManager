import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

public struct RepositoryPackageDownloadService: Sendable {
    private let maximumPackageBytes: Int64
    public init(maximumPackageBytes: Int64 = 2 * 1024 * 1024 * 1024) { self.maximumPackageBytes = maximumPackageBytes }

    public func download(_ package: RepositoryPackageRecord, to directory: URL) async throws -> URL {
        guard package.trust == .authenticated, package.size > 0, package.size <= maximumPackageBytes,
              package.sha256.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil,
              let scheme = package.sourceURL.scheme?.lowercased(), ["https", "http"].contains(scheme),
              package.sourceURL.host != nil else { throw RepositoryPackageDownloadError.invalidMetadata }
        let directoryValues = try? directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        if directoryValues?.isDirectory != true {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
        }
        let verifiedDirectory = try directory.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard verifiedDirectory.isDirectory == true, verifiedDirectory.isSymbolicLink != true else {
            throw RepositoryPackageDownloadError.unsafeDestination
        }
        var request = URLRequest(url: package.sourceURL)
        request.timeoutInterval = 180
        request.cachePolicy = .reloadIgnoringLocalCacheData
        let (temporaryURL, response) = try await BoundedRepositoryFileDownload(maximumBytes: package.size, originalURL: package.sourceURL).download(request)
        defer { try? FileManager.default.removeItem(at: temporaryURL) }
        guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw RepositoryPackageDownloadError.httpFailure((response as? HTTPURLResponse)?.statusCode ?? -1)
        }
        if let finalURL = response.url, !BoundedRepositoryFileDownload.sameOrigin(finalURL, package.sourceURL) {
            throw RepositoryPackageDownloadError.crossOriginRedirect
        }
        let attributes = try FileManager.default.attributesOfItem(atPath: temporaryURL.path)
        let actualSize = (attributes[.size] as? NSNumber)?.int64Value ?? -1
        guard actualSize == package.size else { throw RepositoryPackageDownloadError.sizeMismatch }
        let digest = try SHA256Digest.fileHex(at: temporaryURL)
        guard digest.byteCount == UInt64(package.size), digest.digest == package.sha256 else { throw RepositoryPackageDownloadError.checksumMismatch }
        let safeID = package.packageIdentifier.replacingOccurrences(of: "[^A-Za-z0-9+.-]", with: "_", options: .regularExpression)
        let safeVersion = package.version.replacingOccurrences(of: "[^A-Za-z0-9+:.~_-]", with: "_", options: .regularExpression)
        let destination = directory.appendingPathComponent("\(safeID)_\(safeVersion)_\(package.sha256.prefix(16)).deb")
        if FileManager.default.fileExists(atPath: destination.path) {
            let values = try destination.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            guard values.isRegularFile == true, values.isSymbolicLink != true,
                  try SHA256Digest.fileHex(at: destination).digest == package.sha256 else {
                throw RepositoryPackageDownloadError.destinationConflict
            }
            return destination
        }
        try FileManager.default.moveItem(at: temporaryURL, to: destination)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: destination.path)
        return destination
    }
}

private final class BoundedRepositoryFileDownload: NSObject, URLSessionDownloadDelegate, @unchecked Sendable {
    private let maximumBytes: Int64
    private let originalURL: URL
    private let lock = NSLock()
    private var continuation: CheckedContinuation<(URL, URLResponse), Error>?
    private var session: URLSession?
    private var downloadedURL: URL?
    private var response: URLResponse?
    private var finished = false

    init(maximumBytes: Int64, originalURL: URL) { self.maximumBytes = maximumBytes; self.originalURL = originalURL }

    static func sameOrigin(_ lhs: URL, _ rhs: URL) -> Bool {
        func port(_ url: URL) -> Int? {
            if let value = url.port { return value }
            switch url.scheme?.lowercased() { case "https": return 443; case "http": return 80; default: return nil }
        }
        return lhs.scheme?.lowercased() == rhs.scheme?.lowercased() &&
            lhs.host?.lowercased() == rhs.host?.lowercased() && port(lhs) == port(rhs)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        guard let target = request.url, Self.sameOrigin(originalURL, target) else {
            completionHandler(nil); task.cancel(); finish(.failure(RepositoryPackageDownloadError.crossOriginRedirect)); return
        }
        completionHandler(request)
    }

    func download(_ request: URLRequest) async throws -> (URL, URLResponse) {
        try await withCheckedThrowingContinuation { continuation in
            lock.lock(); self.continuation = continuation; lock.unlock()
            let session = URLSession(configuration: .ephemeral, delegate: self, delegateQueue: nil)
            lock.lock(); self.session = session; lock.unlock()
            session.downloadTask(with: request).resume()
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask,
                    didWriteData bytesWritten: Int64, totalBytesWritten: Int64, totalBytesExpectedToWrite: Int64) {
        if totalBytesWritten > maximumBytes || totalBytesExpectedToWrite > maximumBytes {
            downloadTask.cancel()
            finish(.failure(RepositoryPackageDownloadError.transferTooLarge))
        }
    }

    func urlSession(_ session: URLSession, downloadTask: URLSessionDownloadTask, didFinishDownloadingTo location: URL) {
        let destination = FileManager.default.temporaryDirectory.appendingPathComponent("IM-Repo-DL-\(UUID().uuidString).tmp")
        do {
            try FileManager.default.copyItem(at: location, to: destination)
            lock.lock(); downloadedURL = destination; response = downloadTask.response; lock.unlock()
        } catch {
            finish(.failure(RepositoryPackageDownloadError.network(error.localizedDescription)))
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if let error {
            lock.lock(); let alreadyFinished = finished; lock.unlock()
            if !alreadyFinished { finish(.failure(RepositoryPackageDownloadError.network(error.localizedDescription))) }
            return
        }
        lock.lock(); let url = downloadedURL; let response = self.response ?? task.response; lock.unlock()
        guard let url, let response else { finish(.failure(RepositoryPackageDownloadError.network("下载任务未生成文件或响应"))); return }
        finish(.success((url, response)))
    }

    private func finish(_ result: Result<(URL, URLResponse), Error>) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let continuation = self.continuation; self.continuation = nil
        let session = self.session; self.session = nil
        let completedURL = downloadedURL
        lock.unlock()
        if case .failure = result, let completedURL { try? FileManager.default.removeItem(at: completedURL) }
        session?.finishTasksAndInvalidate()
        continuation?.resume(with: result)
    }
}

public enum RepositoryPackageDownloadError: Error, LocalizedError, Equatable {
    case invalidMetadata, httpFailure(Int), crossOriginRedirect, sizeMismatch, checksumMismatch, transferTooLarge, unsafeDestination, destinationConflict, network(String)
    public var errorDescription: String? {
        switch self {
        case .invalidMetadata: return "软件包下载元数据无效或超过允许大小。"
        case .httpFailure(let status): return "软件包下载失败（HTTP \(status)）。"
        case .crossOriginRedirect: return "软件包下载发生跨源重定向，已拒绝。"
        case .sizeMismatch: return "下载文件大小与签名索引不一致。"
        case .checksumMismatch: return "下载文件 SHA-256 与签名索引不一致。"
        case .transferTooLarge: return "下载传输超过签名索引声明的大小，已提前中止。"
        case .unsafeDestination: return "远端 DEB 下载目录不是安全的普通目录。"
        case .destinationConflict: return "远端 DEB 的内容寻址暂存目标已存在但摘要不一致。"
        case .network(let reason): return "软件包下载网络错误：\(reason)"
        }
    }
}
