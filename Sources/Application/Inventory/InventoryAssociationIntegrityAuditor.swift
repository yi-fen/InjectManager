import Foundation

/// Read-only integrity audit for user-managed extended relations. Native Filter.Bundles
/// evidence is never overwritten; duplicate extended links are removed from the view,
/// while orphan references are retained and reported for later reconciliation.
public struct InventoryAssociationIntegrityAuditor: Sendable {
    public init() {}

    public func audit(plugins: [InventoryPlugin], applications: [InventoryApplication],
                      extendedRelations: [String: [String]]) -> InventoryAssociationAudit {
        let pluginByID = Dictionary(plugins.map { ($0.identifier.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
        let appIDs = Set(applications.map { $0.bundleIdentifier.lowercased() })
        var normalized: [String: [String]] = [:]
        var invalid = 0
        var nativeDuplicates = 0
        var orphanPlugins = Set<String>()
        var orphanApps = Set<String>()
        for (rawPluginID, rawBundleIDs) in extendedRelations {
            let pluginID = rawPluginID.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !pluginID.isEmpty else { invalid += rawBundleIDs.count; continue }
            guard let plugin = pluginByID[pluginID] else { orphanPlugins.insert(pluginID); continue }
            let native = Set(plugin.associatedBundleIdentifiers.map { $0.lowercased() })
            var values = Set<String>()
            for raw in rawBundleIDs {
                let bundleID = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard Self.isValidBundleIdentifier(bundleID) else { invalid += 1; continue }
                guard !native.contains(bundleID) else { nativeDuplicates += 1; continue }
                if !appIDs.contains(bundleID) { orphanApps.insert(bundleID) }
                values.insert(bundleID)
            }
            if !values.isEmpty { normalized[pluginID] = values.sorted() }
        }
        return InventoryAssociationAudit(extendedRelations: normalized, invalidRelationCount: invalid,
            nativeDuplicateCount: nativeDuplicates, orphanPluginIdentifiers: orphanPlugins.sorted(),
            orphanBundleIdentifiers: orphanApps.sorted())
    }


    public func audit(index: InventoryDiscoveryIndex) -> InventoryAssociationJoinReport {
        let apps = index.applicationsByBundleIdentifier
        var output: [InventoryPlugin] = []
        var warnings: [String] = []
        for plugin in index.pluginsByIdentifier.values {
            let native = Array(Set(plugin.associatedBundleIdentifiers.map { $0.lowercased() })).sorted()
            let extended = Array(Set(plugin.extendedAssociatedBundleIdentifiers.map { $0.lowercased() })).sorted()
            for bundleID in native + extended where apps[bundleID] == nil {
                warnings.append("插件关联目标当前未发现，保留原关联：\(plugin.identifier) → \(bundleID)")
            }
            output.append(InventoryPlugin(identifier: plugin.identifier, displayName: plugin.displayName,
                packageIdentifier: plugin.packageIdentifier, managedPackageIdentifier: plugin.managedPackageIdentifier,
                version: plugin.version, architecture: plugin.architecture, packageStatus: plugin.packageStatus,
                ownership: plugin.ownership, packageKind: plugin.packageKind, components: plugin.components,
                associatedBundleIdentifiers: native, isVerified: plugin.isVerified, author: plugin.author,
                maintainer: plugin.maintainer, sourceName: plugin.sourceName, packageDatabaseRoot: plugin.packageDatabaseRoot,
                extendedAssociatedBundleIdentifiers: extended))
        }
        return InventoryAssociationJoinReport(plugins: output.sorted { $0.displayName.localizedCaseInsensitiveCompare($1.displayName) == .orderedAscending }, warnings: Array(Set(warnings)).sorted())
    }

    private static func isValidBundleIdentifier(_ value: String) -> Bool {
        guard value.count < 256, value.contains("."), !value.hasPrefix("."), !value.hasSuffix("."), !value.contains("..") else { return false }
        return value.unicodeScalars.allSatisfy { CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-").contains($0) }
    }
}

public struct InventoryAssociationAudit: Sendable, Equatable {
    public let extendedRelations: [String: [String]]
    public let invalidRelationCount: Int
    public let nativeDuplicateCount: Int
    public let orphanPluginIdentifiers: [String]
    public let orphanBundleIdentifiers: [String]
    public var hasWarnings: Bool {
        invalidRelationCount > 0 || nativeDuplicateCount > 0 || !orphanPluginIdentifiers.isEmpty || !orphanBundleIdentifiers.isEmpty
    }
}

public struct InventoryAssociationJoinReport: Sendable {
    public let plugins: [InventoryPlugin]
    public let warnings: [String]
}
