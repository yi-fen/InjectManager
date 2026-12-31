import Foundation

/// E9-owned lifecycle coordinator for catalog mutations and their derived local associations.
/// The SQLite catalog's trigger-backed dirty table is the durable outbox; E9 acknowledges a
/// generation only after its catalog projections and all current/stale association projections
/// have been committed to Shared Business Data.
public struct E9CatalogLifecycleCoordinator: Sendable {
    private let catalog: SQLiteRepositoryCatalogRepository
    private let reader: BusinessDataDomainReader
    private let identityReader: E9ManagedPackageIdentityReader
    private let publisher: E9RepositoryCatalogPublisher

    public init(catalog: SQLiteRepositoryCatalogRepository,
                reader: BusinessDataDomainReader,
                identityReader: E9ManagedPackageIdentityReader,
                publisher: E9RepositoryCatalogPublisher) {
        self.catalog = catalog
        self.reader = reader
        self.identityReader = identityReader
        self.publisher = publisher
    }

    @discardableResult
    public func processPendingCatalogMutations(limit: Int = 500) async throws -> Int {
        let pending = try await catalog.pendingCatalogMutationRepositories(limit: limit)
        guard !pending.isEmpty else { return 0 }
        try await rebuildCatalogAndAssociations()
        for item in pending {
            try await catalog.acknowledgeCatalogMutation(repositoryID: item.repositoryID, generation: item.generation)
        }
        return pending.count
    }

    /// Refresh after an E8 inventory commit or a catalog mutation. Dirty E9 generations are
    /// acknowledged only after the full rebuild succeeds; an E8-triggered refresh also drains
    /// any earlier catalog changes that were waiting for a complete inventory snapshot.
    public func refreshAfterInventorySnapshot() async throws {
        let hasCatalogMutations = try await catalog.hasPendingCatalogMutations()
        if !hasCatalogMutations,
           let snapshot = try? await identityReader.readInventorySnapshot(),
           snapshot.isAuthoritative, snapshot.isComplete,
           try await catalog.lastAssociatedInventoryScanID() == snapshot.scanID {
            // E8's post-commit callback may already have rebuilt E9 before the matching
            // E8 invalidation is consumed. Reuse the durable scan marker to avoid repeating
            // the same full Catalog × Inventory join.
            return
        }
        if hasCatalogMutations {
            _ = try await processPendingCatalogMutations()
        } else {
            try await rebuildCatalogAndAssociations()
        }
    }

    /// E8 inventory invalidations are coalesced by committed scan ID. Other source domains,
    /// especially E6 Managed identity, force a rebuild even when E8's scan is unchanged.
    public func refreshAfterInvalidation(sourceOwner: BusinessDataDomain) async throws {
        if sourceOwner == .e8Inventory {
            try await refreshAfterInventorySnapshot()
        } else if try await catalog.hasPendingCatalogMutations() {
            _ = try await processPendingCatalogMutations()
        } else {
            try await rebuildCatalogAndAssociations()
        }
    }

    /// Also used when E8 publishes a new complete inventory snapshot. It does not require an
    /// E9 catalog mutation: E8 changes are an independent input to E9's association business.
    public func rebuildCatalogAndAssociations() async throws {
        let repositories = try await catalog.repositories()
        let activeRepositoryIDs = Set(repositories.filter { $0.isEnabled && $0.refreshState == "verified" }.map(\.id))
        var remotePackages: [RepositoryPackageRecord] = []
        for repository in repositories where activeRepositoryIDs.contains(repository.id) {
            remotePackages.append(contentsOf: try await catalog.packages(repositoryID: repository.id))
        }

        let existingAssociations = try await readAllLatestE9Records(kind: .localPackageAssociation)
        let existingRemotePackages = try await readAllLatestE9Records(kind: .remoteCatalogPackage)
        let existingRepositories = try await readAllLatestE9Records(kind: .repositoryDefinition)
        let revisionFloor = (existingAssociations + existingRemotePackages + existingRepositories).map(\.revision).max() ?? 0
        let revision = max(UInt64(max(1, Date().timeIntervalSince1970 * 1_000_000)), revisionFloor &+ 1)
        let currentRemoteIDs = Set(remotePackages.map(\.id))

        // Publish the current E9 catalog view before associations so readers never observe a
        // new association whose corresponding remote catalog projection has not been committed.
        let currentRepositoryIDs = Set(repositories.map { $0.id.uuidString })
        var repositoryProjections = repositories
        for row in existingRepositories where !currentRepositoryIDs.contains(row.entityID) {
            guard var removed = try? JSONDecoder.businessDataDecoder.decode(RepositoryRecord.self, from: row.payload),
                  removed.refreshState != "removed" else { continue }
            removed.isEnabled = false
            removed.refreshState = "removed"
            removed.lastError = "该软件源已从 E9 权威 Catalog 删除；此记录仅作为共享投影墓碑保留。"
            removed.lastRefresh = nil
            removed.verifiedReleaseSHA256 = nil
            removed.verifiedIndexPath = nil
            removed.verifiedReleaseFields = nil
            removed.verifiedSignerFingerprint = nil
            repositoryProjections.append(removed)
        }
        try await publisher.publish(repositories: repositoryProjections, packages: remotePackages,
            revision: revision, correlationID: "e9-catalog-lifecycle-\(revision)")

        // Publish explicit trust tombstones for remote rows that disappeared from the active,
        // verified catalog set. Consumers must require authenticated trust before download/use.
        for row in existingRemotePackages where !currentRemoteIDs.contains(row.entityID) {
            guard let old = try? JSONDecoder.businessDataDecoder.decode(RepositoryPackageRecord.self, from: row.payload),
                  old.trust != .unknown else { continue }
            let tombstone = RepositoryPackageRecord(repositoryID: old.repositoryID, repositoryName: old.repositoryName,
                packageIdentifier: old.packageIdentifier, name: old.name, version: old.version,
                architecture: old.architecture, component: old.component, section: old.section,
                maintainer: old.maintainer, author: old.author, description: old.description,
                filename: old.filename, size: old.size, sha256: old.sha256, depends: old.depends,
                homepage: old.homepage, icon: old.icon, installedSize: old.installedSize,
                sourceURL: old.sourceURL, trust: .unknown)
            try await publisher.publishRemotePackageTombstone(tombstone, revision: revision,
                correlationID: "e9-catalog-package-tombstone-\(row.entityID)-\(revision)")
        }

        // If there are no active remote packages, there is no E8-dependent association work.
        // Catalog removal/trust tombstones can complete even when E8 has not produced its first scan.
        guard !remotePackages.isEmpty else {
            for row in existingAssociations where !currentRemoteIDs.contains(row.entityID) {
                try await publishStaleAssociation(from: row, revision: revision, correlationID: "e9-catalog-stale-\(revision)")
            }
            return
        }

        let snapshot = try await identityReader.readInventorySnapshot()
        guard snapshot.isAuthoritative && snapshot.isComplete else {
            throw RepositoryLocalPackageAssociationError.inventorySnapshotUnavailable
        }
        let managedPackages = try await identityReader.readManagedPackages(for: snapshot.plugins)
        let associationService = RepositoryLocalPackageStateService()
        for remote in remotePackages {
            let association = associationService.association(for: remote,
                dpkgPackages: snapshot.dpkgPackages, managedPackages: managedPackages,
                localPlugins: snapshot.plugins, inventoryIsComplete: true)
            try await publisher.publishLocalAssociation(association, remoteRecordID: remote.id,
                revision: revision, sourceRecordIDs: [remote.id, remote.repositoryID.uuidString, snapshot.scanID],
                correlationID: "e9-association-lifecycle-\(snapshot.scanID)-\(remote.id)")
        }

        // Associations whose remote Package disappeared, whose repository was disabled, or
        // whose trust/index was revoked remain historical but are no longer presented as matches.
        for row in existingAssociations where !currentRemoteIDs.contains(row.entityID) {
            try await publishStaleAssociation(from: row, revision: revision,
                correlationID: "e9-association-stale-\(snapshot.scanID)-\(row.entityID)", sourceID: snapshot.scanID)
        }
        // Commit the idempotency marker only after every E9 projection succeeds.
        try await catalog.markAssociatedInventoryScanProcessed(scanID: snapshot.scanID, revision: snapshot.revision)
    }

    private func publishStaleAssociation(from row: SharedBusinessDataRecord, revision: UInt64,
                                         correlationID: String, sourceID: String = "e9-catalog") async throws {
        guard let old = try? JSONDecoder.businessDataDecoder.decode(RepositoryLocalPackageAssociation.self, from: row.payload) else { return }
        if case .needsAttention = old.status { return }
        let stale = RepositoryLocalPackageAssociation(packageIdentifier: old.packageIdentifier,
            repositoryID: old.repositoryID, remoteVersion: old.remoteVersion,
            remoteArchitecture: old.remoteArchitecture,
            status: .needsAttention(reason: "对应远端 Package 已从当前启用且验证通过的 Catalog 移除或失去信任；此前本机关联仅保留历史，不再代表当前匹配。"),
            matchedPluginIdentifiers: old.matchedPluginIdentifiers,
            associatedBundleIdentifiers: old.associatedBundleIdentifiers,
            managedPackageIdentifiers: old.managedPackageIdentifiers,
            matchedPlugins: old.matchedPlugins, componentPaths: old.componentPaths,
            applicationIdentifiers: old.applicationIdentifiers)
        try await publisher.publishLocalAssociation(stale, remoteRecordID: row.entityID,
            revision: revision, sourceRecordIDs: [row.id, row.entityID, sourceID],
            correlationID: correlationID)
    }

    private func readAllLatestE9Records(kind: SharedBusinessRecordKind) async throws -> [SharedBusinessDataRecord] {
        var result: [SharedBusinessDataRecord] = []
        var cursor: SharedBusinessDataRecord?
        while true {
            let page = try await reader.read(SharedBusinessDataQuery(requester: .e9Repository,
                owner: .e9Repository, kind: kind, includeHistory: false, limit: 500,
                afterUpdatedAt: cursor?.updatedAt, afterRecordID: cursor?.id))
            result.append(contentsOf: page)
            guard page.count == 500, let last = page.last else { break }
            cursor = last
        }
        return result
    }
}
