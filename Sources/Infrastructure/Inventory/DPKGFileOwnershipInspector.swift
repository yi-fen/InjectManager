import Foundation

/// Read-only, fail-closed check against installed DPKG status and per-package .list manifests.
/// It never invokes dpkg and never mutates package databases.
public struct DPKGFileOwnershipInspector: DPKGPathOwnershipInspecting, Sendable {
    public init() {}

    public func inspect(paths: [String], environment: DeviceEnvironmentSnapshot) async -> DPKGPathOwnershipReport {
        let requested = Set(paths.map { URL(fileURLWithPath: $0).standardizedFileURL.path })
        guard !requested.isEmpty, requested.allSatisfy({ $0.hasPrefix("/") && $0 != "/" }),
              environment.environment != .unknown, !environment.hasConflict,
              let jailbreakRoot = environment.jailbreakRoot, jailbreakRoot.hasPrefix("/") else {
            return .init(state: .indeterminate, checkedPathCount: requested.count,
                         diagnostics: ["目标路径或 E7 环境画像无效，无法证明 DPKG 文件所有权不存在。"])
        }
        let roots: [String]
        switch environment.environment {
        case .rootful:
            roots = [Self.physical("/var/lib/dpkg", root: jailbreakRoot), Self.physical("/Library/dpkg", root: jailbreakRoot)]
        case .rootless:
            roots = [URL(fileURLWithPath: jailbreakRoot).appendingPathComponent("var/lib/dpkg").standardizedFileURL.path]
        case .rootHide:
            roots = [RuntimeJailbreakBridge.rootHidePhysicalPath(for: "/var/lib/dpkg"),
                     RuntimeJailbreakBridge.rootHidePhysicalPath(for: "/Library/dpkg")].compactMap { $0 }
        case .unknown:
            roots = []
        }
        let existingRoots = roots.filter { root in
            Self.isDirectoryNonSymlink(URL(fileURLWithPath: root)) &&
            Self.isRegularNonSymlink(URL(fileURLWithPath: root).appendingPathComponent("status"))
        }
        guard !existingRoots.isEmpty else {
            return .init(state: .indeterminate, checkedPathCount: requested.count,
                         diagnostics: ["未找到可读取的受信任 DPKG status 数据库；不能推断目标文件无管包归属。"])
        }
        var claimed = Set<String>()
        var diagnostics: [String] = []
        var complete = true
        for root in existingRoots {
            let statusURL = URL(fileURLWithPath: root).appendingPathComponent("status")
            guard let statusData = try? DurablePOSIXFile.readInventoryArtifact(statusURL, maximumBytes: 64 * 1024 * 1024),
                  let status = String(data: statusData, encoding: .utf8) else {
                complete = false; diagnostics.append("无法读取 DPKG status：\(statusURL.path)"); continue
            }
            let records = Self.parseDeb822(status)
            if records.isEmpty && !status.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                complete = false; diagnostics.append("DPKG status 无法解析：\(statusURL.path)")
            }
            let diversionsURL = URL(fileURLWithPath: root).appendingPathComponent("diversions")
            if FileManager.default.fileExists(atPath: diversionsURL.path) {
                guard let diversionData = try? DurablePOSIXFile.readInventoryArtifact(diversionsURL, maximumBytes: 16 * 1024 * 1024),
                      let diversionText = String(data: diversionData, encoding: .utf8) else {
                    complete = false; diagnostics.append("无法读取 DPKG diversions 数据库：\(diversionsURL.path)"); continue
                }
                let diversionLines = diversionText.split(whereSeparator: \.isNewline).map(String.init)
                if diversionLines.count % 3 != 0 {
                    complete = false; diagnostics.append("DPKG diversions 数据格式不完整：\(diversionsURL.path)")
                } else {
                    for index in stride(from: 0, to: diversionLines.count, by: 3) {
                        for divertedPath in [diversionLines[index], diversionLines[index + 1]] where divertedPath.hasPrefix("/") {
                            let physical = Self.mapPackagePath(divertedPath, environment: environment, root: jailbreakRoot)
                            if requested.contains(physical) { claimed.insert(physical) }
                        }
                    }
                }
            }
            let info = URL(fileURLWithPath: root).appendingPathComponent("info", isDirectory: true)
            if FileManager.default.fileExists(atPath: info.path), !Self.isDirectoryNonSymlink(info) {
                complete = false; diagnostics.append("DPKG info 目录不是安全的普通目录：\(info.path)"); continue
            }
            for record in records {
                guard let package = record["package"], !package.isEmpty else { continue }
                let tokens = (record["status"] ?? "").split(whereSeparator: \.isWhitespace).map(String.init)
                guard tokens.count == 3, ["install", "hold", "deinstall", "purge", "unknown"].contains(tokens[0]),
                      ["ok", "reinstreq"].contains(tokens[1]),
                      ["installed", "unpacked", "half-installed", "half-configured", "triggers-awaited", "triggers-pending", "config-files"].contains(tokens[2]) else { continue }
                let architecture = record["architecture"]
                var listCandidates: [URL] = []
                if let architecture { listCandidates.append(info.appendingPathComponent("\(package):\(architecture).list")) }
                listCandidates.append(info.appendingPathComponent("\(package).list"))
                guard let listURL = listCandidates.first(where: Self.isRegularNonSymlink),
                      let listData = try? DurablePOSIXFile.readInventoryArtifact(listURL, maximumBytes: 32 * 1024 * 1024),
                      let list = String(data: listData, encoding: .utf8) else {
                    complete = false; diagnostics.append("已安装包 \(package) 缺少可读取的文件清单；不能证明没有路径冲突。")
                    continue
                }
                for line in list.split(whereSeparator: \.isNewline) {
                    let raw = String(line)
                    guard raw.hasPrefix("/"), !raw.contains("/../"), !raw.contains("\\") else { continue }
                    let physical = Self.mapPackagePath(raw, environment: environment, root: jailbreakRoot)
                    if requested.contains(physical) { claimed.insert(physical) }
                }
            }
        }
        if !claimed.isEmpty {
            return .init(state: .conflict, checkedPathCount: requested.count, claimedPaths: Array(claimed),
                         diagnostics: diagnostics + ["一个或多个部署目标已被已安装 DPKG Package 的 .list 清单声明所有权。"])
        }
        guard complete else {
            return .init(state: .indeterminate, checkedPathCount: requested.count,
                         diagnostics: diagnostics + ["DPKG 所有权清单不完整；拒绝把未知归属当作无冲突。"])
        }
        return .init(state: .clear, checkedPathCount: requested.count,
                     diagnostics: ["已检查 \(requested.count) 个目标路径及可读取 DPKG 安装清单，未发现管包所有权冲突。"])
    }

    private static func isDirectoryNonSymlink(_ url: URL) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey]) else { return false }
        return values.isDirectory == true && values.isSymbolicLink != true
    }

    private static func isRegularNonSymlink(_ url: URL) -> Bool {
        guard let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]) else { return false }
        return values.isRegularFile == true && values.isSymbolicLink != true
    }

    private static func physical(_ path: String, root: String) -> String {
        let logical = URL(fileURLWithPath: path).standardizedFileURL.path
        let normalizedRoot = URL(fileURLWithPath: root).standardizedFileURL.path
        if normalizedRoot == "/" || logical == normalizedRoot || logical.hasPrefix(normalizedRoot + "/") { return logical }
        return normalizedRoot + logical
    }

    private static func mapPackagePath(_ path: String, environment: DeviceEnvironmentSnapshot, root: String) -> String {
        switch environment.environment {
        case .rootful:
            return physical(path, root: root)
        case .rootless:
            let normalizedRoot = URL(fileURLWithPath: root).standardizedFileURL.path
            let logical = URL(fileURLWithPath: path).standardizedFileURL.path
            if logical == normalizedRoot || logical.hasPrefix(normalizedRoot + "/") { return logical }
            return URL(fileURLWithPath: normalizedRoot).appendingPathComponent(String(logical.dropFirst())).standardizedFileURL.path
        case .rootHide:
            return RuntimeJailbreakBridge.rootHidePhysicalPath(for: path) ?? path
        case .unknown:
            return path
        }
    }

    private static func parseDeb822(_ text: String) -> [[String: String]] {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n").replacingOccurrences(of: "\r", with: "\n")
        var result: [[String: String]] = []; var current: [String: String] = [:]; var last: String?
        for line in normalized.components(separatedBy: "\n") {
            if line.isEmpty { if !current.isEmpty { result.append(current); current = [:] }; last = nil; continue }
            if line.hasPrefix(" ") || line.hasPrefix("\t") { if let last { current[last, default: ""] += "\n" + line.dropFirst() }; continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = String(line[..<colon]).lowercased()
            current[key] = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces); last = key
        }
        if !current.isEmpty { result.append(current) }
        return result
    }
}
