import Foundation

/// Reads every DPKG status stanza, not only packages that own injection components.
/// E8 consumes this complete local inventory; E9 may use it only for read-only
/// Package-detail association and never mutates DPKG state.
public struct DpkgPackageInventoryScanner: DPKGPackageInventoryScanning {
    private let roots: [String]
    public init(roots: [String] = ["/var/lib/dpkg", "/Library/dpkg"]) { self.roots = roots }

    public func scan(environment: DeviceEnvironmentSnapshot) async throws -> DPKGPackageInventoryScan {
        guard environment.environment != .unknown, !environment.hasConflict, let root = environment.jailbreakRoot else {
            return DPKGPackageInventoryScan(packages: [], metadata: InventoryScanMetadata(source: "dpkg-status-all-packages",
                warnings: ["环境未知或存在冲突，停止读取 DPKG 软件包库存。"], isAuthoritative: false, isComplete: false))
        }
        if environment.environment == .rootHide {
            guard roots.allSatisfy({ RuntimeJailbreakBridge.rootHidePhysicalPath(for: $0) != nil }) else {
                return DPKGPackageInventoryScan(packages: [], metadata: InventoryScanMetadata(source: "dpkg-status-all-packages",
                    warnings: ["RootHide DPKG 路径转换不可用；不猜测数据库路径。"], isAuthoritative: false, isComplete: false))
            }
        }
        let worker = Task.detached(priority: .userInitiated) {
            Self.scanNow(environment: environment.environment, root: root, roots: self.roots)
        }
        return try await withTaskCancellationHandler {
            let result = await worker.value
            try Task.checkCancellation()
            return result
        } onCancel: { worker.cancel() }
    }

    private static func scanNow(environment: DeviceEnvironmentKind, root: String, roots: [String]) -> DPKGPackageInventoryScan {
        let map: (String) -> String = { path in
            if environment == .rootHide { return RuntimeJailbreakBridge.rootHidePhysicalPath(for: path) ?? "" }
            return URL(fileURLWithPath: root).appendingPathComponent(String(path.dropFirst())).standardizedFileURL.path
        }
        var packages: [InventoryDPKGPackage] = []
        var warnings: [String] = []
        var readableRoots = 0
        var seen = Set<String>()
        for configuredRoot in roots {
            if Task.isCancelled { warnings.append("DPKG 库存扫描已取消；本轮结果不完整。"); break }
            let mappedRoot = map(configuredRoot)
            guard !mappedRoot.isEmpty else { continue }
            // RootHide's jbroot can expose system-provided intermediate links such as
            // <jbroot>/var. Resolve only the trusted database root; the final status
            // file is still opened with O_NOFOLLOW and regular-file/stability checks.
            let physicalRoot = URL(fileURLWithPath: mappedRoot)
                .resolvingSymlinksInPath()
                .standardizedFileURL.path
            let statusURL = URL(fileURLWithPath: physicalRoot).appendingPathComponent("status")
            guard FileManager.default.fileExists(atPath: statusURL.path) else { continue }
            guard let data = try? DurablePOSIXFile.readInventoryArtifact(statusURL, maximumBytes: 64 * 1024 * 1024),
                  !data.isEmpty, let content = String(data: data, encoding: .utf8) else {
                warnings.append("DPKG status 文件不可读、类型不安全或超过 64 MiB：\(statusURL.path)")
                continue
            }
            readableRoots += 1
            for fields in parseDeb822(content) {
                if Task.isCancelled { warnings.append("DPKG 库存扫描已取消；本轮结果不完整。"); break }
                guard let packageID = fields["Package"], !packageID.isEmpty else {
                    warnings.append("DPKG status 中存在缺少 Package 字段的 stanza：\(statusURL.path)")
                    continue
                }
                let architecture = fields["Architecture"] ?? "all"
                let identity = physicalRoot + "|" + packageID.lowercased() + "|" + architecture.lowercased()
                guard seen.insert(identity).inserted else { warnings.append("重复 DPKG 包身份：\(packageID) (\(architecture))"); continue }
                let rawStatus = fields["Status"] ?? ""
                let tokens = rawStatus.split(whereSeparator: \.isWhitespace).map(String.init)
                guard tokens.count == 3,
                      ["install", "hold", "deinstall", "purge", "unknown"].contains(tokens[0]),
                      ["ok", "reinstreq"].contains(tokens[1]) else {
                    warnings.append("软件包 \(packageID) 的 Status 字段无效：\(rawStatus)"); continue
                }
                let desired = DPKGPackageDesiredAction(rawValue: tokens[0]) ?? .unknown
                let errorFlag = DPKGPackageErrorFlag(rawValue: tokens[1]) ?? .unknown
                let current = DPKGPackageCurrentState(rawValue: tokens[2]) ?? .unknown
                if current == .unknown { warnings.append("软件包 \(packageID) 的 Current-State 无法识别：\(tokens[2])") }
                let installedSize = fields["Installed-Size"].flatMap(Int64.init)
                if packages.count >= 100_000 {
                    warnings.append("DPKG 软件包数量超过 100,000 条安全上限：\(statusURL.path)")
                    break
                }
                packages.append(InventoryDPKGPackage(packageIdentifier: packageID,
                    displayName: fields["Name"] ?? packageID, version: fields["Version"], architecture: architecture,
                    status: rawStatus, currentState: current, desiredAction: desired, errorFlag: errorFlag,
                    section: fields["Section"], priority: fields["Priority"],
                    essential: (fields["Essential"] ?? "").lowercased() == "yes", maintainer: fields["Maintainer"],
                    author: fields["Author"], description: fields["Description"], homepage: fields["Homepage"],
                    source: fields["Source"], installedSize: installedSize, packageDatabaseRoot: physicalRoot))
            }
        }
        if readableRoots == 0 { warnings.append("没有读取到任何 DPKG status 数据库。") }
        let complete = readableRoots > 0 && warnings.isEmpty
        return DPKGPackageInventoryScan(packages: packages.sorted {
            let order = $0.displayName.localizedCaseInsensitiveCompare($1.displayName)
            if order != .orderedSame { return order == .orderedAscending }
            return $0.id < $1.id
        }, metadata: InventoryScanMetadata(source: "dpkg-status-all-packages", warnings: warnings,
            isAuthoritative: readableRoots > 0, isComplete: complete))
    }

    private static func parseDeb822(_ text: String) -> [[String: String]] {
        var result: [[String: String]] = []; var fields: [String: String] = [:]; var lastKey: String?
        func flush() { if !fields.isEmpty { result.append(fields); fields = [:] }; lastKey = nil }
        for line in text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n").components(separatedBy: "\n") {
            if Task.isCancelled { break }
            if line.isEmpty { flush(); continue }
            if line.hasPrefix(" ") || line.hasPrefix("\t") {
                if let key = lastKey { fields[key, default: ""] += "\n" + String(line.dropFirst()) }
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { lastKey = nil; continue }
            let key = String(line[..<colon]); let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            fields[key] = value; lastKey = key
        }
        flush(); return result
    }
}
