import Foundation
#if canImport(ObjectiveC) && canImport(Darwin)
import ObjectiveC
#endif

/// Fresh, bounded application discovery. It deliberately performs no result caching:
/// each user-triggered scan reads only known roots and at most one container level.
public struct BoundedApplicationInventoryScanner: ApplicationInventoryScanning {
    public let roots: [String]
    public let requiredRoots: Set<String>
    public let maximumApplicationBundles: Int
    public init(roots: [String]? = nil,
                requiredRoots: Set<String> = ["/Applications", "/var/containers/Bundle/Application"],
                maximumApplicationBundles: Int = 20_000) {
        self.roots = roots ?? Self.defaultRoots()
        self.requiredRoots = requiredRoots
        self.maximumApplicationBundles = max(1, maximumApplicationBundles)
    }

    private static func defaultRoots() -> [String] {
        var roots = [
            "/Applications",
            "/System/Applications",
            "/System/Library/CoreServices",
            "/var/containers/Bundle/Application",
            "/private/var/containers/Bundle/Application",
            "/var/jb/Applications"
        ]

        // RootHide/libroot may expose the bootstrap through a randomized physical root.
        // These are supplemental optional roots; E8 completeness still depends on the
        // standard iOS roots and never guesses a random jbroot directory name.
        let runtime = RuntimeJailbreakBridge.snapshot()
        if let root = runtime.rootHideJBRoot {
            roots.append((root as NSString).appendingPathComponent("Applications"))
        }
        if let prefix = runtime.librootJBRootPrefix {
            roots.append((prefix as NSString).appendingPathComponent("Applications"))
        }
        for logical in ["/Applications", "/var/jb/Applications"] {
            if let physical = RuntimeJailbreakBridge.rootHidePhysicalPath(for: logical) {
                roots.append(physical)
            }
        }
        if let adjacentRoot = RuntimeJailbreakBridge.executableAdjacentJBRoot() {
            roots.append((adjacentRoot as NSString).appendingPathComponent("Applications"))
        }
        return Array(Set(roots)).sorted()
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
            scanRoots: for logicalRoot in Set(self.roots).sorted() {
                if Task.isCancelled { budgetExhausted = true; warnings.append("APP 扫描已取消；本轮结果不完整。"); break }
                // Resolve a bootstrap/jbroot symlink once at the root. Individual .app
                // bundles still reject symlinks and Info.plist reads use O_NOFOLLOW.
                let rootURL = URL(fileURLWithPath: logicalRoot).resolvingSymlinksInPath()
                let root = rootURL.standardizedFileURL.path
                guard Self.realDirectory(rootURL) else {
                    if self.requiredRoots.contains(logicalRoot) { warnings.append("必需应用目录不可访问：\(logicalRoot)") }
                    continue
                }
                do {
                    let children = try fm.contentsOfDirectory(at: rootURL,
                        includingPropertiesForKeys: [.isDirectoryKey, .isSymbolicLinkKey], options: [.skipsHiddenFiles])
                    readable.insert(logicalRoot)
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

            // LaunchServices is a supplemental name/path source. It is not allowed to turn
            // a failed filesystem snapshot into a deletion-authoritative complete snapshot.
            if !budgetExhausted, !Task.isCancelled {
                for app in LaunchServicesApplicationCatalog.applications() {
                    if Task.isCancelled { budgetExhausted = true; break }
                    if discoveredBundleCount >= self.maximumApplicationBundles { budgetExhausted = true; break }
                    let key = app.bundleIdentifier.lowercased()
                    if var existing = records[key] {
                        if let name = app.localizedName?.trimmingCharacters(in: .whitespacesAndNewlines),
                           !name.isEmpty, name != existing.displayName {
                            existing = Self.withDisplayName(name, application: existing)
                            records[key] = existing
                        }
                        continue
                    }
                    discoveredBundleCount += 1
                    // LaunchServices is supplemental. Invalid/placeholder proxies must not
                    // turn an otherwise complete filesystem snapshot into an incomplete one.
                    var supplementalWarnings: [String] = []
                    Self.add(URL(fileURLWithPath: app.bundlePath),
                             root: Self.classificationRoot(forBundlePath: app.bundlePath),
                             preferredDisplayName: app.localizedName,
                             into: &records, warnings: &supplementalWarnings)
                }
            }

            if budgetExhausted { warnings.append("应用扫描达到数量上限（\(self.maximumApplicationBundles)）；本轮结果不完整，不可用于删除旧库存。") }
            let complete = !budgetExhausted && !readable.isEmpty && self.requiredRoots.isSubset(of: readable) && warnings.isEmpty
            let metadata = InventoryScanMetadata(source: "fresh-bounded-filesystem-plus-launchservices-scan-no-cache", warnings: warnings,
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
    private static func add(_ url: URL, root: String, preferredDisplayName: String? = nil,
                            into records: inout [String: InventoryApplication], warnings: inout [String]) {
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
        // Prefer the bundle's own preferred-language InfoPlist.strings. LaunchServices is
        // a useful fallback, but its private proxy can expose the base development name on
        // some RootHide/iOS 17 containers (for example Amap instead of 高德地图).
        let localized = Self.localizedBundleDisplayName(bundleURL: url)
            ?? preferredDisplayName
            ?? (info["CFBundleDisplayName"] as? String)
            ?? (info["CFBundleName"] as? String)
            ?? (info["CFBundleExecutable"] as? String)
        let executable = (info["CFBundleExecutable"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        let executablePath: String? = executable.flatMap { name in
            guard !name.isEmpty, !name.contains("/"), !name.contains("..") else { return nil }
            let candidate = url.appendingPathComponent(name).standardizedFileURL
            return FileManager.default.fileExists(atPath: candidate.path) ? candidate.path : nil
        }
        let name = localized ?? bundleID
        let path = url.standardizedFileURL.path
        let icon = Self.iconReference(in: info, bundleURL: url)
        let system = root == "/Applications" || root == "/System/Applications" || root == "/System/Library/CoreServices" || path.hasPrefix("/System/")
        let record = InventoryApplication(bundleIdentifier: bundleID, displayName: name,
            version: info["CFBundleShortVersionString"] as? String ?? info["CFBundleVersion"] as? String,
            buildVersion: info["CFBundleVersion"] as? String, bundlePath: path,
            isSystemApplication: system, isVerified: true, executableName: executable, executablePath: executablePath,
            iconPath: icon.path, iconAssetName: icon.assetName)
        let key = bundleID.lowercased()
        if let old = records[key] {
            if rank(record) > rank(old) { records[key] = record }
        } else { records[key] = record }
    }
    private static func localizedBundleDisplayName(bundleURL: URL) -> String? {
        for language in Locale.preferredLanguages.prefix(8) {
            for lproj in lprojCandidates(forPreferredLanguage: language) {
                let stringsURL = bundleURL
                    .appendingPathComponent("\(lproj).lproj", isDirectory: true)
                    .appendingPathComponent("InfoPlist.strings")
                guard let data = try? DurablePOSIXFile.readInventoryArtifact(stringsURL, maximumBytes: 1024 * 1024),
                      let strings = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
                    continue
                }
                for key in ["CFBundleDisplayName", "CFBundleName"] {
                    let value = (strings[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
                    if let value, !value.isEmpty { return value }
                }
            }
        }
        return nil
    }

    static func lprojCandidates(forPreferredLanguage language: String) -> [String] {
        let normalized = language.replacingOccurrences(of: "_", with: "-").lowercased()
        let parts = normalized.split(separator: "-").map(String.init)
        guard let languageCode = parts.first, !languageCode.isEmpty else { return [] }

        let scriptCode: String?
        if let script = parts.first(where: { $0.count == 4 }) {
            scriptCode = script.prefix(1).uppercased() + script.dropFirst().lowercased()
        } else {
            scriptCode = nil
        }
        let regionCode = parts.first { part in
            part.count == 2 || (part.count == 3 && part.allSatisfy { $0.isLetter })
        }?.uppercased()

        var candidates: [String] = []
        func append(_ value: String) {
            let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !candidates.contains(trimmed) { candidates.append(trimmed) }
        }

        if languageCode == "zh" {
            let traditionalRegions: Set<String> = ["TW", "HK", "MO"]
            if scriptCode == "Hant" || regionCode.map(traditionalRegions.contains) == true {
                append("zh-Hant-\(regionCode ?? "TW")")
                append("zh-Hant")
                append("zh_\(regionCode ?? "TW")")
                if regionCode == "HK" { append("zh-HK") }
                if regionCode == "MO" { append("zh-MO") }
                append("zh_TW")
            } else {
                append("zh-Hans-\(regionCode ?? "CN")")
                append("zh-Hans")
                append("zh_\(regionCode ?? "CN")")
                append("zh_CN")
            }
        }

        if let scriptCode {
            if let regionCode { append("\(languageCode)-\(scriptCode)-\(regionCode)") }
            append("\(languageCode)-\(scriptCode)")
        }
        if let regionCode {
            append("\(languageCode)-\(regionCode)")
            append("\(languageCode)_\(regionCode)")
        }
        append(languageCode)
        return candidates
    }

    private static func iconReference(in info: [String: Any], bundleURL: URL) -> (path: String?, assetName: String?) {
        var assetName = (info["CFBundleIconName"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines)
        var iconNames: [String] = []
        let iconContainers = [info["CFBundleIcons"], info["CFBundleIcons~ipad"]].compactMap { $0 as? [String: Any] }
        for container in iconContainers {
            if let primary = container["CFBundlePrimaryIcon"] as? [String: Any] {
                if let name = primary["CFBundleIconName"] as? String, !name.isEmpty { assetName = name }
                if let files = primary["CFBundleIconFiles"] as? [String] { iconNames.append(contentsOf: files) }
            }
            if let files = container["CFBundleIconFiles"] as? [String] { iconNames.append(contentsOf: files) }
        }
        if let files = info["CFBundleIconFiles"] as? [String] { iconNames.append(contentsOf: files) }
        if let file = info["CFBundleIconFile"] as? String { iconNames.append(file) }

        let root = bundleURL.standardizedFileURL.path
        let fm = FileManager.default
        for rawName in iconNames {
            let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty, !name.contains("..") else { continue }
            let baseURL = bundleURL.appendingPathComponent(name).standardizedFileURL
            var candidates: [URL] = [baseURL]
            let ext = baseURL.pathExtension
            if ext.isEmpty {
                candidates += ["", "@2x", "@3x"].map { suffix in
                    bundleURL.appendingPathComponent(name + suffix + ".png").standardizedFileURL
                }
            } else {
                let stem = baseURL.deletingPathExtension().lastPathComponent
                let directory = baseURL.deletingLastPathComponent()
                candidates += ["@2x", "@3x"].map { suffix in
                    directory.appendingPathComponent(stem + suffix).appendingPathExtension(ext)
                }
            }
            for candidate in candidates {
                let candidatePath = candidate.path
                guard candidatePath == root || candidatePath.hasPrefix(root + "/"),
                      fm.fileExists(atPath: candidatePath),
                      let values = try? candidate.resourceValues(forKeys: [.isDirectoryKey]),
                      values.isDirectory != true else { continue }
                return (candidatePath, assetName)
            }
        }
        return (nil, assetName)
    }

    private static func rank(_ app: InventoryApplication) -> Int {
        if app.isSystemApplication { return 3 }
        if app.bundlePath.hasPrefix("/var/jb/Applications/") { return 2 }
        if app.bundlePath.contains("/Bundle/Application/") { return 1 }
        return 2
    }

    private static func classificationRoot(forBundlePath path: String) -> String {
        if path.hasPrefix("/System/") || path == "/Applications" || path.hasPrefix("/Applications/") {
            return "/Applications"
        }
        if path.contains("/Bundle/Application/") { return "/var/containers/Bundle/Application" }
        if path.contains("/Applications/") { return "/var/jb/Applications" }
        return ""
    }

    private static func withDisplayName(_ name: String, application: InventoryApplication) -> InventoryApplication {
        InventoryApplication(bundleIdentifier: application.bundleIdentifier, displayName: name,
            version: application.version, buildVersion: application.buildVersion, bundlePath: application.bundlePath,
            isSystemApplication: application.isSystemApplication, isVerified: application.isVerified,
            executableName: application.executableName, executablePath: application.executablePath,
            iconPath: application.iconPath, iconAssetName: application.iconAssetName)
    }

    private static func validBundleID(_ value: String) -> Bool {
        value.count < 256 && value.contains(".") && !value.hasPrefix(".") && !value.hasSuffix(".") && !value.contains("..") &&
        value.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-").contains($0) }
    }
}

/// Runtime-only LaunchServices enumeration. InjectManager does not link a private
/// framework; if these selectors are unavailable, filesystem scanning remains authoritative.
private enum LaunchServicesApplicationCatalog {
    struct Item: Sendable {
        let bundleIdentifier: String
        let bundlePath: String
        let localizedName: String?
    }

    #if canImport(ObjectiveC) && canImport(Darwin)
    private typealias ClassObjectFunction = @convention(c) (AnyClass, Selector) -> Unmanaged<AnyObject>?
    private typealias InstanceObjectFunction = @convention(c) (AnyObject, Selector) -> Unmanaged<AnyObject>?
    #endif

    static func applications() -> [Item] {
        #if canImport(ObjectiveC) && canImport(Darwin)
        loadLaunchServicesIfNeeded()
        guard let workspaceClass = NSClassFromString("LSApplicationWorkspace") else { return [] }

        let defaultSelector = NSSelectorFromString("defaultWorkspace")
        let allSelector = NSSelectorFromString("allApplications")
        guard let defaultMethod = class_getClassMethod(workspaceClass, defaultSelector),
              let allMethod = class_getInstanceMethod(workspaceClass, allSelector) else { return [] }

        let defaultImplementation = method_getImplementation(defaultMethod)
        let defaultFunction = unsafeBitCast(defaultImplementation, to: ClassObjectFunction.self)
        guard let workspace = defaultFunction(workspaceClass, defaultSelector)?.takeUnretainedValue() else { return [] }

        let allImplementation = method_getImplementation(allMethod)
        let allFunction = unsafeBitCast(allImplementation, to: InstanceObjectFunction.self)
        guard let proxies = allFunction(workspace, allSelector)?.takeUnretainedValue() as? [AnyObject] else { return [] }

        return proxies.compactMap { proxy in
            guard let identifier = string(proxy, selectors: ["bundleIdentifier", "applicationIdentifier"]),
                  let url = url(proxy, selectors: ["bundleURL"]) else { return nil }
            let path = url.standardizedFileURL.path
            guard !path.isEmpty else { return nil }
            return Item(bundleIdentifier: identifier, bundlePath: path,
                        localizedName: string(proxy, selectors: ["localizedName", "localizedShortName"]))
        }
        #else
        return []
        #endif
    }

    #if canImport(ObjectiveC) && canImport(Darwin)
    private static func loadLaunchServicesIfNeeded() {
        let paths = [
            "/System/Library/Frameworks/MobileCoreServices.framework/MobileCoreServices",
            "/System/Library/PrivateFrameworks/MobileCoreServices.framework/MobileCoreServices"
        ]
        for path in paths where NSClassFromString("LSApplicationWorkspace") == nil {
            _ = path.withCString { dlopen($0, RTLD_NOW | RTLD_LOCAL) }
        }
    }

    private static func string(_ object: AnyObject, selectors: [String]) -> String? {
        for name in selectors {
            let selector = NSSelectorFromString(name)
            guard object.responds(to: selector) else { continue }
            let value = object.perform(selector)?.takeUnretainedValue() as? String
            let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let trimmed, !trimmed.isEmpty { return trimmed }
        }
        return nil
    }

    private static func url(_ object: AnyObject, selectors: [String]) -> URL? {
        for name in selectors {
            let selector = NSSelectorFromString(name)
            guard object.responds(to: selector) else { continue }
            if let url = object.perform(selector)?.takeUnretainedValue() as? URL { return url }
        }
        return nil
    }
    #endif
}
