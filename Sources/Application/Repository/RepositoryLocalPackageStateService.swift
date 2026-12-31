import Foundation

/// Detail-only, read-only projection joining a remote Package to independently authoritative
/// E8 facts. It never infers Package ownership from names, filenames, Section or payload paths.
public enum RepositoryLocalPackageAssociationError: Error, LocalizedError, Equatable {
    case inventorySnapshotUnavailable
    public var errorDescription: String? {
        "E8 尚未发布权威且完整的库存快照；E9 拒绝推断本机 Package 状态。"
    }
}

public struct RepositoryLocalPackageStateService: Sendable {
    private let versions = DebianVersionComparator()
    public init() {}

    /// Production path for E9 detail association: calculate from the verified E6/E8
    /// inputs, then persist the exact result in the E9-owned shared projection.
    @discardableResult
    public func associationAndPublish(for remote: RepositoryPackageRecord,
                                      managedPackageReader: E9ManagedPackageIdentityReader,
                                      publisher: E9RepositoryCatalogPublisher,
                                      revision: UInt64,
                                      correlationID: String) async throws -> RepositoryLocalPackageAssociation {
        let snapshot = try await managedPackageReader.readInventorySnapshot()
        guard snapshot.isAuthoritative && snapshot.isComplete else {
            throw RepositoryLocalPackageAssociationError.inventorySnapshotUnavailable
        }
        let result = try await association(for: remote, dpkgPackages: snapshot.dpkgPackages,
            localPlugins: snapshot.plugins, inventoryIsComplete: snapshot.isComplete,
            managedPackageReader: managedPackageReader)
        try await publisher.publishLocalAssociation(result, remoteRecordID: remote.id,
            revision: revision, sourceRecordIDs: [remote.id, remote.repositoryID.uuidString],
            correlationID: correlationID)
        return result
    }

    /// E9's production cross-business path: resolve E6-owned Managed Package identities
    /// through the E9-bound shared-data reader, then join them with E8 Plugin inventory.
    public func association(for remote: RepositoryPackageRecord,
                            dpkgPackages: [InventoryDPKGPackage],
                            localPlugins: [InventoryPlugin],
                            inventoryIsComplete: Bool,
                            managedPackageReader: E9ManagedPackageIdentityReader) async throws -> RepositoryLocalPackageAssociation {
        let managedPackages = try await managedPackageReader.readManagedPackages(for: localPlugins)
        return association(for: remote, dpkgPackages: dpkgPackages, managedPackages: managedPackages,
                           localPlugins: localPlugins, inventoryIsComplete: inventoryIsComplete)
    }

    public func association(for remote: RepositoryPackageRecord,
                            dpkgPackages: [InventoryDPKGPackage],
                            managedPackages: [ManagedPackageRecord] = [],
                            localPlugins: [InventoryPlugin] = [],
                            inventoryIsComplete: Bool) -> RepositoryLocalPackageAssociation {
        guard remote.trust == .authenticated else {
            return RepositoryLocalPackageAssociation(packageIdentifier: remote.packageIdentifier, repositoryID: remote.repositoryID,
                remoteVersion: remote.version, remoteArchitecture: remote.architecture,
                status: .needsAttention(reason: "远端 Package 元数据尚未通过该软件源固定密钥的 Release 签名和 SHA-256 索引校验；不参与本机版本匹配。"))
        }
        let packageID = remote.packageIdentifier
        let dpkgCandidates = dpkgPackages.filter { $0.packageIdentifier.caseInsensitiveCompare(packageID) == .orderedSame }
        let compatibleDPKG = dpkgCandidates.filter { local in
            remote.architecture == "all" || local.architecture == "all" || local.architecture.caseInsensitiveCompare(remote.architecture) == .orderedSame
        }

        // A Managed Package is eligible only when the caller supplies E6's published
        // authoritative Managed identity, the E8 Plugin projection is verified, and the
        // E6 record explicitly owns that Plugin. A Managed ID alone is never compared
        // to a remote Debian Package ID.
        let managedByID = Dictionary(managedPackages.map { ($0.managedPackageIdentifier, $0) }, uniquingKeysWith: { first, _ in first })
        let managedPluginMatches = localPlugins.filter { plugin in
            guard plugin.isVerified, plugin.packageKind == .managedPackage,
                  let managedID = plugin.managedPackageIdentifier,
                  let managed = managedByID[managedID], managed.state == .installed || managed.state == .modified,
                  managed.pluginIdentifiers.contains(where: { $0.caseInsensitiveCompare(plugin.identifier) == .orderedSame }),
                  let identity = managed.pluginIdentityDescriptors.first(where: { $0.pluginIdentifier.caseInsensitiveCompare(plugin.identifier) == .orderedSame }),
                  let debianID = identity.debianPackageIdentifier ?? identity.source.debianPackageIdentifier,
                  debianID.caseInsensitiveCompare(packageID) == .orderedSame else { return false }
            return true
        }
        let validDPKGPlugins = localPlugins.filter { plugin in
            plugin.isVerified && plugin.packageKind == .dpkgPackage &&
            (plugin.packageIdentifier?.caseInsensitiveCompare(packageID) == .orderedSame)
        }

        let status: RepositoryLocalPackageStatus
        if !dpkgCandidates.isEmpty && compatibleDPKG.isEmpty && managedPluginMatches.isEmpty {
            status = .architectureMismatch(localArchitectures: Array(Set(dpkgCandidates.map(\.architecture))).sorted())
        } else if compatibleDPKG.count + managedPluginMatches.count > 1 {
            status = .ambiguous(matchCount: compatibleDPKG.count + managedPluginMatches.count)
        } else if let local = compatibleDPKG.first {
            status = dpkgStatus(local, remote: remote)
        } else if let plugin = managedPluginMatches.first,
                  let managedID = plugin.managedPackageIdentifier,
                  let managed = managedByID[managedID] {
            let identity = managed.pluginIdentityDescriptors.first { $0.pluginIdentifier.caseInsensitiveCompare(plugin.identifier) == .orderedSame }
            let localArchitecture = identity?.source.debianArchitecture
            let localVersion = identity?.source.debianVersion ?? identity?.versionEvidence.first(where: { $0.kind == .debianPackageVersion })?.value
            if remote.architecture != "all", localArchitecture == nil {
                status = .needsAttention(reason: "Managed 插件已通过 E8 保存的 Debian Package ID 关联，但原始 DEB Architecture 证据缺失；不能借用 Mach-O arm64 等 CPU 架构代替 Debian Architecture。")
            } else if let localArchitecture, localArchitecture.caseInsensitiveCompare(remote.architecture) != .orderedSame {
                status = .architectureMismatch(localArchitectures: [localArchitecture])
            } else if managed.state == .modified {
                status = .needsAttention(reason: "Managed Package 当前处于 modified 状态；必须先完成本机文件/Receipt 对账，不能直接执行远端更新。")
            } else if identity?.source.kind == .repositoryDownload,
                      identity?.source.repositoryTrust == .authenticated,
                      identity?.source.repositoryIdentifier?.caseInsensitiveCompare(remote.repositoryID.uuidString) == .orderedSame,
                      identity?.source.debianPackageIdentifier?.caseInsensitiveCompare(remote.packageIdentifier) == .orderedSame,
                      identity?.source.repositoryComponent?.caseInsensitiveCompare(remote.component) == .orderedSame,
                      let localVersion {
                status = versionStatus(owner: .managedPackage, installedVersion: localVersion,
                    remoteVersion: remote.version, rawStatus: "managed; repository-backed identity verified")
            } else {
                // Imported-local records may be associated for display, but they are never
                // silently promoted to repository-backed update ownership.
                status = .installed(owner: .managedPackage, installedVersion: localVersion,
                    rawStatus: "managed; remote association is read-only because original repository identity is absent or different")
            }
        } else if !inventoryIsComplete {
            status = .inventoryUnavailable
        } else {
            status = .notInstalled
        }

        let matched = (validDPKGPlugins + managedPluginMatches).sorted { $0.identifier < $1.identifier }
        let details = matched.map(RepositoryLocalPluginDetail.init(plugin:))
        let apps = Array(Set(matched.flatMap { $0.associatedBundleIdentifiers + $0.extendedAssociatedBundleIdentifiers })).sorted()
        let managedIDs = Array(Set(managedPluginMatches.compactMap(\.managedPackageIdentifier))).sorted()
        let components = Array(Set(matched.flatMap { $0.components.map(\.path) })).sorted()
        return RepositoryLocalPackageAssociation(packageIdentifier: packageID, repositoryID: remote.repositoryID,
            remoteVersion: remote.version, remoteArchitecture: remote.architecture, status: status,
            matchedPluginIdentifiers: details.map(\.identifier), associatedBundleIdentifiers: apps,
            managedPackageIdentifiers: managedIDs, matchedPlugins: details, componentPaths: components,
            applicationIdentifiers: apps)
    }

    private func dpkgStatus(_ local: InventoryDPKGPackage, remote: RepositoryPackageRecord) -> RepositoryLocalPackageStatus {
        if local.errorFlag == .reinstallRequired || local.currentState.needsAttention || local.currentState == .unknown {
            return .needsAttention(reason: "本机 DPKG 状态为 \(local.status)，不是可确认的完整安装状态。")
        }
        guard local.currentState.isFullyInstalled else { return .notInstalled }
        return versionStatus(owner: .dpkgPackage, installedVersion: local.version,
                             remoteVersion: remote.version, rawStatus: local.status,
                             held: local.desiredAction == .hold)
    }

    private func versionStatus(owner: InventoryPackageKind, installedVersion: String?, remoteVersion: String,
                               rawStatus: String?, held: Bool = false) -> RepositoryLocalPackageStatus {
        guard let installedVersion else { return .installed(owner: owner, installedVersion: nil, rawStatus: rawStatus) }
        switch versions.compare(remoteVersion, installedVersion) {
        case .orderedDescending:
            return held ? .updateHeld(installedVersion: installedVersion, remoteVersion: remoteVersion)
                : .updateAvailable(owner: owner, installedVersion: installedVersion, remoteVersion: remoteVersion)
        case .orderedAscending:
            return .remoteOlder(owner: owner, installedVersion: installedVersion, remoteVersion: remoteVersion)
        case .orderedSame:
            return .installed(owner: owner, installedVersion: installedVersion, rawStatus: rawStatus)
        }
    }
}
