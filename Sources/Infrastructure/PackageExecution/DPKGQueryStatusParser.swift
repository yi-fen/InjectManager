import Foundation

/// Strict parser for dpkg-query's `${db:Status-Abbrev}\t${Version}` output.
/// The three status columns are Desired / Status / Error; only `ii ` is installed.
public enum DPKGQueryStatusParser {
    public static func parseSuccessfulOutput(_ output: String, packageIdentifier: String) -> E6DPKGInstallResult {
        let fields = output.trimmingCharacters(in: .whitespacesAndNewlines).components(separatedBy: "\t")
        guard fields.count == 2, !fields[1].isEmpty else {
            return .init(state: .pendingReconciliation, packageIdentifier: packageIdentifier,
                requestedVersion: "", installedVersion: nil,
                diagnostic: "DPKG 状态记录格式异常；不能据此判定安装或回滚：\(output)")
        }
        let abbreviation = fields[0].trimmingCharacters(in: .whitespacesAndNewlines)
        if abbreviation == "un" || abbreviation == "rc" {
            return .init(state: .notInstalled, packageIdentifier: packageIdentifier, requestedVersion: "",
                installedVersion: nil, diagnostic: "DPKG 状态为未安装（\(abbreviation)）。")
        }
        guard abbreviation == "ii" else {
            return .init(state: .pendingReconciliation, packageIdentifier: packageIdentifier,
                requestedVersion: "", installedVersion: fields[1],
                diagnostic: "DPKG 处于非稳定状态（\(abbreviation)）；保留任务并要求后续对账：\(output)")
        }
        return .init(state: .installed, packageIdentifier: packageIdentifier, requestedVersion: "",
            installedVersion: fields[1], diagnostic: "Persona99 dpkg-query 已确认 ii（desired=install, status=installed）。")
    }

    public static func parseNoRecordExit(status: Int32, output: String, packageIdentifier: String) -> E6DPKGInstallResult {
        let normalized = output.lowercased()
        if status == 1 && normalized.contains("no packages found matching") {
            return .init(state: .notInstalled, packageIdentifier: packageIdentifier, requestedVersion: "",
                installedVersion: nil, diagnostic: "dpkg-query 明确报告没有匹配的包记录；视为未安装。")
        }
        return .init(state: .pendingReconciliation, packageIdentifier: packageIdentifier, requestedVersion: "",
            installedVersion: nil, diagnostic: "DPKG 查询未能取得权威状态（exit=\(status)）：\(output)")
    }
}
