import Foundation

/// Publishes E6-owned Managed Package identity as a read-only cross-business projection.
/// Receipt payloads and Manifest component hashes remain in E6's authoritative Repository.
public struct E6ManagedPackageSharedDataPublisher: Sendable {
    private let repository: any E6ManagedPackageStore
    private let adapter: BusinessDataRepositoryPublisherAdapter

    public init(repository: any E6ManagedPackageStore, adapter: BusinessDataRepositoryPublisherAdapter) {
        self.repository = repository
        self.adapter = adapter
    }

    public func publish(_ record: ManagedPackageRecord) async throws {
        try await adapter.publish(kind: .managedPackageIdentity,
            entityID: record.managedPackageIdentifier,
            revision: revision(for: record.updatedAt), value: record,
            sourceRecordIDs: [record.manifestIdentifier, record.receiptIdentifier] + [record.sourceE1BatchIdentifier, record.sourceE1AnalysisDigest].compactMap { $0 },
            correlationID: record.receiptIdentifier, updatedAt: record.updatedAt)
    }

    public func publishAll() async throws {
        var records = try await repository.managedPackages()
        if let tombstoneReader = repository as? any E6ManagedPackageTombstoneReading {
            records.append(contentsOf: try await tombstoneReader.managedPackageTombstones())
        }
        // Publish older snapshots first so a later reinstall supersedes an older tombstone.
        for record in records.sorted(by: { $0.updatedAt < $1.updatedAt }) {
            try await publish(record)
        }
    }

    public func publishRemoval(_ record: ManagedPackageRecord) async throws {
        let removalTime = max(Date(), record.updatedAt.addingTimeInterval(0.001))
        let tombstone = ManagedPackageRecord(
            managedPackageIdentifier: record.managedPackageIdentifier, displayName: record.displayName,
            version: record.version, architecture: record.architecture, description: record.description,
            author: record.author, maintainer: record.maintainer, homepage: record.homepage,
            iconPath: record.iconPath, originalFileName: record.originalFileName,
            originalInputSHA256: record.originalInputSHA256, sourceE1BatchIdentifier: record.sourceE1BatchIdentifier, sourceE1AnalysisDigest: record.sourceE1AnalysisDigest,
            inputFormat: record.inputFormat,
            manifestIdentifier: record.manifestIdentifier, receiptIdentifier: record.receiptIdentifier,
            pluginIdentifiers: record.pluginIdentifiers, pluginIdentityDescriptors: record.pluginIdentityDescriptors,
            state: .uninstalled, installedAt: record.installedAt, updatedAt: removalTime)
        try await publish(tombstone)
    }

    private func revision(for date: Date) -> UInt64 {
        UInt64(max(1, date.timeIntervalSince1970 * 1_000))
    }
}
