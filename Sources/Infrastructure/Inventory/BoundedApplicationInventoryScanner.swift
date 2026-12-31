import Foundation

/// Fresh, bounded application discovery. It deliberately performs no result caching:
/// each user-triggered scan reads only known roots and at most one container level.
public struct BoundedApplicationInventoryScanner: ApplicationInventoryScanning {
    public let roots: [String]
    public let requiredRoots: Set<String>
    public let maximumApplicationBundles: Int
    public init(roots: [String] = ["/Applications", "/System/Applications", "/System/Library/CoreServices", "/var/containers/Bundle/Application", "/private/var/containers/Bundle/Application", "/var/jb/Applications"], requiredRoots: Set<String> = ["/Applications", "/var/containers/Bundle/Application"], maximumApplicationBundles: Int = 20_000) {
        self.roots = roots; self.requiredRoots = requiredRoots
        self.maximumApplicationBundles = max(1, maximumApplicationBundles)
    }
    public func scan() async throws -> ApplicationInventoryScan {
        let worker = Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var records: [String: InventoryApplication] = [:]
            var readable = Set<String>()
            var warnings: [String] = []
            var discoveredBundleCount = 0
            var budgetExhausted = false
            // Root listing is intentionally shallow; no app data or arbitrary filesystem recursion.
            scanRoots: for root in Set(self.roots).sorted() {
                if Task.isCancelled { budgetExhausted = true; warnings.append("APP 扫描已取消；本轮结果不完整。"); break }
                guard Self.realDirectory(URL(fileURLWithPath: root)) else {
                    if self.requiredRoots.contains(root) { warnings.append("必需应用目录不可访问：\(root)") }
                    continue
                }
                do {
                    let children = try fm.contentsOfDirectory(at: URL(fileURLWithPath: root),
                        includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles])
                    readable.insert(root)
                    for child in children {
                        if Task.isCancelled { budgetExhausted = true; warnings.append("APP 扫描已取消；本轮结果不完整。"); break scanRoots }
                        if discoveredBundleCount >= self.maximumApplicationBundles { budgetExhausted = true; break scanRoots }
                        if child.pathExtension.lowercased() == "app" {
                            discoveredBundleCount += 1
                            Self.add(child, root: root, into: &records, warnings: &warnings)
                        } else if root.contains("Bundle/Application"), Self.realDirectory(child) {
                            // App Store container UUID -> .app. Exactly one child level.
                            let nested = try fm.contentsOfDirectory(at: child,
                                includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles])
                            for app in nested where app.pathExtension.lowercased() == "app" {
                                if Task.isCancelled { budgetExhausted = true; warnings.append("APP 扫描已取消；本轮结果不完整。"); break scanRoots }
                                if discoveredBundleCount >= self.maximumApplicationBundles { budgetExhausted = true; break scanRoots }
                                discoveredBundleCount += 1
                                Self.add(app, root: root, into: &records, warnings: &warnings)
                            }
                        }
                    }
                } catch { warnings.append("应用目录读取失败 \(root)：\(error.localizedDescription)") }
            }
            if budgetExhausted { warnings.append("应用扫描达到数量上限（\(self.maximumApplicationBundles)）；本轮结果不完整，不可用于删除旧库存。") }
            let complete = !budgetExhausted && !readable.isEmpty && self.requiredRoots.isSubset(of: readable) && warnings.isEmpty
            let metadata = InventoryScanMetadata(source: "fresh-bounded-filesystem-scan-no-cache", warnings: warnings,
                isAuthoritative: !readable.isEmpty, isComplete: complete)
            return ApplicationInventoryScan(applications: records.values.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }, metadata: metadata)
        }
        return try await withTaskCancellationHandler {
            let result = await worker.value
            try Task.checkCancellation()
            return result
        } onCancel: {
            worker.cancel()
        }
    }
    private static func realDirectory(_ url: URL) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return values.isDirectory == true && values.isSymbolicLink != true
    }
    private static func add(_ url: URL, root: String, into records: inout [String: InventoryApplication], warnings: inout [String]) {
        guard realDirectory(url) else { return }
        let infoURL = url.appendingPathComponent("Info.plist")
        // Read the metadata through the shared descriptor-relative O_NOFOLLOW reader.
        // A path-based resourceValues check followed by Data(contentsOf:) would leave a
        // symlink-swap window between validation and the actual read.
        guard let data = try? DurablePOSIXFile.readInventoryArtifact(infoURL, maximumBytes: 2 * 1024 * 1024),
              let info = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
              let bundleID = info["CFBundleIdentifier"] as? String, validBundleID(bundleID) else {
            warnings.append("忽略无效或无法读取 Info.plist 的应用目录：\(url.path)"); return
        }
        // Fast inventory path: use the already-read Info.plist only. Loading several
        // localized InfoPlist.strings files per bundle causes extra random I/O.
        let localized = (info["CFBundleDisplayName"] as? String) ?? (info["CFBundleName"] as? String) ?? (info["CFBundleExecutable"] as? String)
        let executable = (info["CFBundleExecutable"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let executablePath: String? = executable.flatMap { name in
            guard !name.isEmpty, !name.contains("/"), !name.contains("..") else { return nil }
            let candidate = url.appendingPathComponent(name).standardizedFileURL
            return FileManager.default.fileExists(atPath: candidate.path) ? candidate.path : nil
        }
        let name = localized ?? bundleID
        let path = url.standardizedFileURL.path
        let system = root == "/Applications" || root == "/System/Applications" || root == "/System/Library/CoreServices" || path.hasPrefix("/System/")
        let record = InventoryApplication(bundleIdentifier: bundleID, displayName: name,
            version: info["CFBundleShortVersionString"] as? String ?? info["CFBundleVersion"] as? String,
            buildVersion: info["CFBundleVersion"] as? String, bundlePath: path,
            isSystemApplication: system, isVerified: true, executableName: executable, executablePath: executablePath)
        let key = bundleID.lowercased()
        if let old = records[key] {
            if rank(record) > rank(old) { records[key] = record }
        } else { records[key] = record }
    }
    private static func rank(_ app: InventoryApplication) -> Int {
        if app.isSystemApplication { return 3 }
        if app.bundlePath.hasPrefix("/var/jb/Applications/") { return 2 }
        if app.bundlePath.contains("/Bundle/Application/") { return 1 }
        return 2
    }
    private static func validBundleID(_ value: String) -> Bool {
        value.count < 256 && value.contains(".") && !value.hasPrefix(".") && !value.hasSuffix(".") && !value.contains("..") &&
        value.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-").contains($0) }
    }
}
