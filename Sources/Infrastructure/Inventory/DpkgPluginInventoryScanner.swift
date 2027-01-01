import Foundation

/// Read-only package ownership reconciliation. A component is DPKG-owned only when
/// both an installed status stanza and that package's .list manifest claim its path.
public struct DpkgPluginInventoryScanner: PluginInventoryScanning {
    private let dpkgRoots: [String]
    private let injectionRoots: [String]
    public init(dpkgRoots: [String] = ["/var/lib/dpkg", "/Library/dpkg"], injectionRoots: [String] = ["/usr/lib/TweakInject", "/Library/MobileSubstrate/DynamicLibraries", "/Library/Substitute/DynamicLibraries", "/Library/TweakInject/Tweaks/DynamicLibraries"]) {
        self.dpkgRoots = dpkgRoots; self.injectionRoots = injectionRoots
    }
    public func scan(environment: DeviceEnvironmentSnapshot) async throws -> PluginInventoryScan {
        guard environment.environment != .unknown, !environment.hasConflict, let root = environment.jailbreakRoot else {
            return PluginInventoryScan(plugins: [], metadata: InventoryScanMetadata(source: "dpkg-and-injection-roots", warnings: ["环境未知或存在冲突，停止插件扫描；不会猜测 Bootstrap 路径。"], isAuthoritative: false, isComplete: false))
        }
        if environment.environment == .rootHide {
            let mapped = (dpkgRoots + injectionRoots).allSatisfy { RuntimeJailbreakBridge.rootHidePhysicalPath(for: $0) != nil }
            guard mapped else {
                return PluginInventoryScan(plugins: [], metadata: InventoryScanMetadata(source: "dpkg-and-injection-roots", warnings: ["RootHide 物理路径转换 API 不可用；停止扫描，不使用猜测路径。"], isAuthoritative: false, isComplete: false))
            }
        }
        let worker = Task.detached(priority: .userInitiated) { Self.scanNow(root: root, environment: environment.environment, dpkgRoots: self.dpkgRoots, injectionRoots: self.injectionRoots) }
        return try await withTaskCancellationHandler {
            let result = await worker.value
            try Task.checkCancellation()
            return result
        } onCancel: { worker.cancel() }
    }
    private static func scanNow(root: String, environment: DeviceEnvironmentKind, dpkgRoots configuredDPKG: [String], injectionRoots configuredInjection: [String]) -> PluginInventoryScan {
        let fm = FileManager.default
        let map: (String) -> String = { path in
            if environment == .rootHide { return RuntimeJailbreakBridge.rootHidePhysicalPath(for: path) ?? "" }
            return physical(path, root: root)
        }
        func canonicalMappedRoot(_ path: String) -> String {
            URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
        }
        let injectionRoots = configuredInjection.map(map).filter { !$0.isEmpty }.map(canonicalMappedRoot)
        let dpkgRoots = configuredDPKG.map(map).filter { !$0.isEmpty }.map(canonicalMappedRoot)
        var warnings: [String] = []
        var missingListPackages: [String] = []
        var readableDB = false
        var plugins: [InventoryPlugin] = []
        var claimed = Set<String>()
        // Package identity is scoped by database root and architecture. A package
        // with the same Debian name in another dpkg root/architecture is distinct.
        var seenPackageIDs = Set<String>()
        // Read each injection directory once. Pairing is then O(1) per dylib stem,
        // rather than re-enumerating the same directory for every package.
        var directoryEntries: [String: [String: String]] = [:]
        let maximumEntriesPerInjectionRoot = 20_000
        var truncatedInjectionRoots = Set<String>()
        for directory in Array(Set(injectionRoots)).sorted() {
            if Task.isCancelled { warnings.append("插件扫描已取消；本轮结果不完整。"); break }
            do {
                let entries = try fm.contentsOfDirectory(atPath: directory)
                if entries.count > maximumEntriesPerInjectionRoot {
                    truncatedInjectionRoots.insert(directory)
                    warnings.append("注入目录条目超过上限（\(maximumEntriesPerInjectionRoot)），已截断：\(directory)")
                }
                let boundedEntries = entries.prefix(maximumEntriesPerInjectionRoot)
                directoryEntries[directory] = Dictionary(boundedEntries.map { ($0.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
            } catch {
                warnings.append("注入目录无法读取：\(directory)（\(error.localizedDescription)）")
            }
        }
        for dbRoot in dpkgRoots {
            if Task.isCancelled { warnings.append("插件扫描已取消；本轮结果不完整。"); break }
            let statusPath = dbRoot + "/status"
            let statusData: Data
            do {
                guard let data = try DurablePOSIXFile.readInventoryArtifact(URL(fileURLWithPath: statusPath), maximumBytes: 64 * 1024 * 1024) else { continue }
                statusData = data
            } catch {
                warnings.append("拒绝读取不安全或发生变化的 DPKG status：\(statusPath)（\(error.localizedDescription)）")
                continue
            }
            guard let text = String(data: statusData, encoding: .utf8) else {
                warnings.append("DPKG status 不是有效 UTF-8：\(statusPath)")
                continue
            }
            readableDB = true
            let parsed = parseDeb822(text)
            let normalizedStatus = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
            let paragraphCount = normalizedStatus.components(separatedBy: "\n\n").filter { !$0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }.count
            if paragraphCount != parsed.count { warnings.append("DPKG status 存在无法解析的软件包 stanza：\(statusPath)") }
            if parsed.isEmpty { warnings.append("DPKG status 为空或没有有效软件包记录：\(statusPath)") }
            for fields in parsed {
                if Task.isCancelled { warnings.append("插件扫描已取消；本轮结果不完整。"); break }
                guard let package = fields["Package"], !package.isEmpty else { continue }
                let architecture = fields["Architecture"] ?? "all-or-unspecified"
                let packageIdentity = dbRoot + "|" + package.lowercased() + "|" + architecture.lowercased()
                guard seenPackageIDs.insert(packageIdentity).inserted else { warnings.append("DPKG status 出现重复 Package/Architecture 标识：\(package) (\(architecture))"); continue }
                let status = fields["Status"] ?? ""
                let tokens = status.split(whereSeparator: \.isWhitespace).map(String.init)
                guard tokens.count == 3,
                      ["install", "hold", "deinstall", "purge", "unknown"].contains(tokens[0]),
                      ["ok", "reinstreq"].contains(tokens[1]),
                      ["not-installed", "config-files", "installed", "unpacked", "half-installed", "half-configured", "triggers-awaited", "triggers-pending"].contains(tokens[2]) else {
                    warnings.append("软件包 \(package) 的 Status 字段无效或不完整，已跳过：\(statusPath)")
                    continue
                }
                guard ["installed", "unpacked", "half-installed", "half-configured", "triggers-awaited", "triggers-pending"].contains(tokens[2]) else { continue }
                let info = dbRoot + "/info"
                let candidates = (fields["Architecture"].map { [info + "/" + package + ":" + $0 + ".list"] } ?? []) + [info + "/" + package + ".list"]
                var listPath: String?
                var listText: String?
                for candidate in candidates {
                    do {
                        guard let data = try DurablePOSIXFile.readInventoryArtifact(URL(fileURLWithPath: candidate), maximumBytes: 32 * 1024 * 1024) else { continue }
                        guard let decoded = String(data: data, encoding: .utf8) else {
                            warnings.append("DPKG .list 不是有效 UTF-8：\(candidate)")
                            continue
                        }
                        listPath = candidate
                        listText = decoded
                        break
                    } catch {
                        warnings.append("拒绝读取不安全或发生变化的 DPKG .list：\(candidate)（\(error.localizedDescription)）")
                    }
                }
                guard let listPath, let list = listText else {
                    missingListPackages.append(package)
                    continue
                }
                var components: [InventoryComponent] = []
                let listedPaths = list.split(whereSeparator: \.isNewline)
                if listedPaths.count > 200_000 {
                    warnings.append("软件包 \(package) 的 .list 超过 200,000 条目上限，已截断：\(listPath)")
                }
                for rawSlice in listedPaths.prefix(200_000) {
                    if Task.isCancelled { warnings.append("插件扫描已取消；本轮结果不完整。"); break }
                    let raw = String(rawSlice)
                    guard !raw.contains("/../"), !raw.contains("\\") else { continue }
                    let logicalPath = normalizedPackagePath(raw, root: root, environment: environment)
                    // Most dpkg payload paths are unrelated to injection. Reject them
                    // before RootHide translation and filesystem metadata lookups.
                    guard configuredInjection.contains(where: { logicalPath == $0 || logicalPath.hasPrefix($0 + "/") }) else { continue }
                    let mappedPath = map(logicalPath)
                    let path = URL(fileURLWithPath: mappedPath).resolvingSymlinksInPath().standardizedFileURL.path
                    guard injectionRoots.contains(where: { path == $0 || path.hasPrefix($0 + "/") }), fm.fileExists(atPath: path) else { continue }
                    if let component = describe(path) {
                        components.append(component); claimed.insert(path)
                    }
                }
                guard !components.isEmpty else { continue }
                let id = "dpkg:" + dbRoot + ":" + package + ":" + architecture
                plugins.append(InventoryPlugin(identifier: id, displayName: fields["Name"] ?? package,
                    packageIdentifier: package, version: fields["Version"], architecture: fields["Architecture"], packageStatus: status,
                    ownership: .packageManager, packageKind: .dpkgPackage, components: unique(components),
                    associatedBundleIdentifiers: nativeBundleIDs(in: components), isVerified: true,
                    author: fields["Author"], maintainer: fields["Maintainer"], sourceName: fields["Source"], packageDatabaseRoot: dbRoot))
            }
        }
        if !missingListPackages.isEmpty {
            let preview = missingListPackages.prefix(5).joined(separator: ", ")
            warnings.append("\(missingListPackages.count) 个已安装软件包缺少可读取的文件清单，不能确认组件归属：\(preview)")
        }
        if !readableDB { warnings.append("没有读取到可解析的 dpkg status 数据库；散装组件归属将保持未知。") }
        // Reconcile a same-basename Filter plist with each discovered dylib. A
        // maintainer-script-created plist may be absent from dpkg .list; it is shown
        // as a supplemental component but never used to establish file ownership.
        for index in plugins.indices where plugins[index].packageKind == .dpkgPackage {
            var components = plugins[index].components
            let dylibStems = components.filter { $0.kind == "Dylib" }.map { URL(fileURLWithPath: $0.path).deletingPathExtension().lastPathComponent.lowercased() }
            for directory in injectionRoots {
                guard let entries = directoryEntries[directory] else { continue }
                for stem in dylibStems {
                    let match = entries[stem + ".plist"] ?? entries[stem + ".plist.filterkit-disabled"]
                    guard let match else { continue }
                    let plistPath = directory + "/" + match
                    if let component = describe(plistPath), !components.contains(where: { $0.path == component.path }) { components.append(component) }
                }
            }
            let ids = nativeBundleIDs(in: components)
            plugins[index] = InventoryPlugin(identifier: plugins[index].identifier, displayName: plugins[index].displayName,
                packageIdentifier: plugins[index].packageIdentifier, version: plugins[index].version, architecture: plugins[index].architecture,
                packageStatus: plugins[index].packageStatus, ownership: plugins[index].ownership, packageKind: plugins[index].packageKind,
                components: unique(components), associatedBundleIdentifiers: ids, isVerified: plugins[index].isVerified,
                author: plugins[index].author, maintainer: plugins[index].maintainer, sourceName: plugins[index].sourceName,
                packageDatabaseRoot: plugins[index].packageDatabaseRoot,
                extendedAssociatedBundleIdentifiers: plugins[index].extendedAssociatedBundleIdentifiers)
        }

        var loosePlugins: [InventoryPlugin] = []
        var readableInjectionRoots = Set<String>()
        for directory in Array(Set(injectionRoots)).sorted() {
            guard let indexedEntries = directoryEntries[directory] else { continue }
            let entries = Array(indexedEntries.values)
            readableInjectionRoots.insert(directory)
            let plistByStem = Dictionary(entries.compactMap { entry -> (String, String)? in
                let lower = entry.lowercased()
                if lower.hasSuffix(".plist.filterkit-disabled") {
                    let suffix = ".plist.filterkit-disabled"
                    return (String(lower.dropLast(suffix.count)), directory + "/" + entry)
                }
                if lower.hasSuffix(".plist") { return (String(lower.dropLast(6)), directory + "/" + entry) }
                return nil
            }, uniquingKeysWith: { first, _ in first })
            for entry in entries {
                let lower = entry.lowercased()
                let componentPath = directory + "/" + entry
                let knownContainer = lower.hasSuffix(".dylib") || lower.hasSuffix(".framework") || lower.hasSuffix(".bundle") || lower.hasSuffix(".appex")
                let extensionlessMachO = URL(fileURLWithPath: entry).pathExtension.isEmpty && Self.hasMachOMagic(componentPath)
                guard knownContainer || extensionlessMachO else { continue }
                guard let primary = describe(componentPath, allowExtensionlessMachO: extensionlessMachO), !claimed.contains(componentPath) else { continue }
                var components = [primary]
                if lower.hasSuffix(".dylib"),
                   let plistPath = plistByStem[URL(fileURLWithPath: entry).deletingPathExtension().lastPathComponent.lowercased()],
                   let plist = describe(plistPath) { components.append(plist) }
                loosePlugins.append(InventoryPlugin(identifier: "component:" + componentPath,
                    displayName: URL(fileURLWithPath: entry).deletingPathExtension().lastPathComponent,
                    ownership: .unknown, packageKind: .unknown, components: unique(components),
                    associatedBundleIdentifiers: nativeBundleIDs(in: components), isVerified: false))
            }
        }
        plugins.append(contentsOf: loosePlugins)
        let hasAnyReadableRoot = readableDB || !readableInjectionRoots.isEmpty
        let complete = readableDB && !readableInjectionRoots.isEmpty && truncatedInjectionRoots.isEmpty && warnings.isEmpty
        if !complete { warnings.append("插件扫描范围不完整；本轮结果仅作增量发现，不能据此删除旧库存。") }
        return PluginInventoryScan(plugins: plugins.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending },
            metadata: InventoryScanMetadata(source: "dpkg-status+package-list+bounded-injection-roots", warnings: warnings, isAuthoritative: hasAnyReadableRoot, isComplete: complete))
    }
    private static func physical(_ path: String, root: String) -> String {
        let logical = URL(fileURLWithPath: path).standardizedFileURL.path
        guard root != "/" else { return logical }
        let normalizedRoot = URL(fileURLWithPath: root).standardizedFileURL.path
        if logical == normalizedRoot || logical.hasPrefix(normalizedRoot + "/") { return logical }
        let bootstrapPrefixes = ["/usr/", "/Library/", "/etc/", "/bin/", "/sbin/", "/Applications/"]
        guard bootstrapPrefixes.contains(where: { logical.hasPrefix($0) }) else { return logical }
        return normalizedRoot + logical
    }

    /// dpkg manifests may contain rootful paths, rootless `/var/jb` paths, relative
    /// `./` entries, or an already physical random RootHide jbroot prefix. Normalize
    /// all of them to the bootstrap-relative logical path used by injection roots.
    static func normalizedPackagePath(_ raw: String, root: String, environment: DeviceEnvironmentKind) -> String {
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if value.hasPrefix("./") { value = String(value.dropFirst(1)) }
        if !value.hasPrefix("/") { value = "/" + value }
        value = URL(fileURLWithPath: value).standardizedFileURL.path

        for prefix in ["/private/var/jb", "/var/jb"] {
            if value == prefix { return "/" }
            if value.hasPrefix(prefix + "/") {
                value = String(value.dropFirst(prefix.count))
                if value.isEmpty { value = "/" }
            }
        }

        let standardizedRoot = URL(fileURLWithPath: root).standardizedFileURL.path
        let resolvedRoot = URL(fileURLWithPath: root).resolvingSymlinksInPath().standardizedFileURL.path
        var rootAliases = Set([standardizedRoot, resolvedRoot])
        for alias in [standardizedRoot, resolvedRoot] where alias.hasPrefix("/private/var/") || alias.hasPrefix("/var/") {
            if alias.hasPrefix("/private/var/") {
                rootAliases.insert("/var/" + alias.dropFirst("/private/var/".count))
            } else if alias.hasPrefix("/var/") {
                rootAliases.insert("/private/var/" + alias.dropFirst("/var/".count))
            }
        }
        for normalizedRoot in rootAliases where normalizedRoot != "/" {
            if value == normalizedRoot { return "/" }
            if value.hasPrefix(normalizedRoot + "/") {
                value = String(value.dropFirst(normalizedRoot.count))
                if value.isEmpty { value = "/" }
                break
            }
        }
        return value
    }

    private static func parseDeb822(_ text: String) -> [[String: String]] {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var records: [[String: String]] = []; var current: [String: String] = [:]; var last: String?
        for line in normalized.components(separatedBy: "\n") {
            if line.isEmpty { if !current.isEmpty { records.append(current); current = [:] }; last = nil; continue }
            if line.hasPrefix(" ") || line.hasPrefix("\t") { if let last { current[last, default: ""] += "\n" + line.dropFirst() }; continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]); let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            current[key] = value; last = key
        }
        if !current.isEmpty { records.append(current) }; return records
    }
    private static func describe(_ path: String, allowExtensionlessMachO: Bool = false) -> InventoryComponent? {
        let url = URL(fileURLWithPath: path).standardizedFileURL
        guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey]),
              values.isSymbolicLink != true else { return nil }
        let isDirectory = values.isDirectory == true
        let name = url.lastPathComponent
        let ext = url.pathExtension.lowercased()
        let lowerName = url.lastPathComponent.lowercased()
        let kind: String
        if (ext == "dylib" || (allowExtensionlessMachO && ext.isEmpty)), values.isRegularFile == true { kind = "Dylib" }
        else if (ext == "plist" || lowerName.hasSuffix(".plist.filterkit-disabled")), values.isRegularFile == true { kind = "Filter Plist" }
        else if isDirectory && ext == "framework" { kind = "Framework" }
        else if isDirectory && (ext == "bundle" || ext == "appex") { kind = "Bundle" }
        else { return nil }
        return InventoryComponent(name: name, kind: kind, path: url.path)
    }
    /// Reads only the four-byte Mach-O/fat magic. Full slice parsing, SHA-256 and
    /// Objective-C extraction belong to explicit deep-analysis requests, not inventory scans.
    private static func hasMachOMagic(_ path: String) -> Bool {
        guard let data = try? DurablePOSIXFile.readInventoryArtifactPrefix(URL(fileURLWithPath: path), byteCount: 4),
              data.count == 4 else { return false }
        return BinaryFileMagic.isMachO(data)
    }

    private static func nativeBundleIDs(in components: [InventoryComponent]) -> [String] {
        var result = Set<String>()
        for component in components where component.kind == "Filter Plist" {
            let plistURL = URL(fileURLWithPath: component.path)
            guard let data = try? DurablePOSIXFile.readInventoryArtifact(plistURL, maximumBytes: 2 * 1024 * 1024),
                  let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any],
                  let filter = plist["Filter"] as? [String: Any], let activeBundles = filter["Bundles"] as? [String] else { continue }
            // Do not trust restoration metadata embedded in a Filter plist. The E8
            // repository independently restores the immutable native allowlist from its
            // root-owned filter_policy_baselines table after component discovery.
            for bundle in activeBundles where validBundleID(bundle) { result.insert(bundle) }
        }
        return result.sorted()
    }
    private static func validBundleID(_ value: String) -> Bool {
        value.count < 256 && value.contains(".") && !value.hasPrefix(".") && !value.hasSuffix(".") && !value.contains("..") && value.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-").contains($0) }
    }
    private static func unique(_ items: [InventoryComponent]) -> [InventoryComponent] {
        Dictionary(items.map { ($0.path, $0) }, uniquingKeysWith: { first, _ in first }).values.sorted { $0.path < $1.path }
    }
}
