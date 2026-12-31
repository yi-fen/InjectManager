import Foundation

/// E4 derives target facts from E8 APP/plugin projections and BIC evidence, then persists its own result.
public struct E4ApplicationAnalysisService: Sendable {
    private let repository: any E4ApplicationAnalysisRepository
    private let inventoryReader: BusinessDataDomainReader
    private let binary: E4ApplicationBinaryEvidenceUseCase
    private let publisher: BusinessDataRepositoryPublisherAdapter
    public init(repository: any E4ApplicationAnalysisRepository, inventoryReader: BusinessDataDomainReader,
                binary: E4ApplicationBinaryEvidenceUseCase, publisher: BusinessDataRepositoryPublisherAdapter) {
        self.repository = repository; self.inventoryReader = inventoryReader; self.binary = binary; self.publisher = publisher
    }
    public func analyze(bundleIdentifier: String, binaryRequests: [BinaryAnalysisRequest], now: Date = .now) async throws -> E4ApplicationTargetRecord {
        let appQuery = SharedBusinessDataQuery(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
            kind: .inventoryApplication, entityID: bundleIdentifier.lowercased(), limit: 1)
        guard let appProjection = try await inventoryReader.read(appQuery).first,
              let app = try? JSONDecoder.businessDataDecoder.decode(InventoryApplication.self, from: appProjection.payload) else {
            throw E4ApplicationAnalysisError.applicationNotFound
        }
        let markerRows = try await inventoryReader.read(.init(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let markerRow = markerRows.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRow.payload),
              marker.scanID == appProjection.provenance.correlationID,
              marker.isAuthoritative, marker.isComplete,
              marker.applicationIdentifiers.contains(app.id) else { throw E4ApplicationAnalysisError.inventorySnapshotUnavailable }
        guard !binaryRequests.isEmpty, binaryRequests.count <= 32 else { throw E4ApplicationAnalysisError.invalidBinaryRequestSet }
        let bundleRoot = URL(fileURLWithPath: app.bundlePath).standardizedFileURL.path + "/"
        guard binaryRequests.allSatisfy({ request in
            request.inputID.caseInsensitiveCompare(app.bundleIdentifier) == .orderedSame ||
            URL(fileURLWithPath: request.relativePath).standardizedFileURL.path == app.executablePath.map { URL(fileURLWithPath: $0).standardizedFileURL.path } ||
            URL(fileURLWithPath: request.relativePath).standardizedFileURL.path.hasPrefix(bundleRoot)
        }) else { throw E4ApplicationAnalysisError.binaryIdentityMismatch }
        var reports: [BinaryEvidenceReport] = []
        for request in binaryRequests { reports.append(try await binary.execute(request)) }
        let pluginRecords = try await inventoryReader.read(SharedBusinessDataQuery(requester: .e4ApplicationAnalysis,
            owner: .e8Inventory, kind: .inventoryPlugin, limit: 10_000))
        let plugins = pluginRecords.filter { marker.pluginIdentifiers.contains($0.entityID) && $0.provenance.correlationID == marker.scanID }
            .compactMap { try? JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: $0.payload) }
        let related = plugins.filter { $0.associatedBundleIdentifiers.contains { $0.caseInsensitiveCompare(app.bundleIdentifier) == .orderedSame } || $0.extendedAssociatedBundleIdentifiers.contains { $0.caseInsensitiveCompare(app.bundleIdentifier) == .orderedSame } }.map(\.identifier).sorted()
        let record = E4ApplicationTargetRecord(id: app.bundleIdentifier.lowercased(), bundleIdentifier: app.bundleIdentifier,
            displayName: app.displayName, bundlePath: app.bundlePath, executablePath: app.executablePath,
            isSystemApplication: app.isSystemApplication, binaryEvidenceReferences: reports.map(BinaryEvidenceReference.init(report:)),
            sourceInventoryRecordID: appProjection.id, inventoryScanID: marker.scanID, relatedPluginIdentifiers: related,
            diagnostics: reports.flatMap(\.diagnostics), analyzedAt: now)
        let revision = UInt64(max(1, now.timeIntervalSince1970 * 1_000))
        try await repository.save(record, revision: revision)
        try await publisher.publish(kind: .applicationTarget, entityID: record.bundleIdentifier.lowercased(), revision: revision,
            value: record, sourceRecordIDs: [appProjection.id], correlationID: record.bundleIdentifier, updatedAt: now)
        try await publisher.publish(kind: .applicationRelationship, entityID: record.bundleIdentifier.lowercased(), revision: revision,
            value: related, sourceRecordIDs: related, correlationID: record.bundleIdentifier, updatedAt: now)
        return record
    }
    public func republishPersistedRecords() async throws {
        let markerRows = try await inventoryReader.read(.init(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let markerRow = markerRows.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRow.payload),
              marker.isAuthoritative, marker.isComplete else { return }
        for record in try await repository.all() where record.inventoryScanID == marker.scanID && marker.applicationIdentifiers.contains(record.bundleIdentifier.lowercased()) {
            let rows = try await inventoryReader.read(.init(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
                kind: .inventoryApplication, entityID: record.bundleIdentifier.lowercased(), limit: 1))
            guard let source = rows.first, source.id == record.sourceInventoryRecordID,
                  source.provenance.correlationID == marker.scanID else { continue }
            let revision = UInt64(max(1, record.analyzedAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .applicationTarget, entityID: record.bundleIdentifier.lowercased(), revision: revision,
                value: record, sourceRecordIDs: [source.id], correlationID: marker.scanID, updatedAt: record.analyzedAt)
            try await publisher.publish(kind: .applicationRelationship, entityID: record.bundleIdentifier.lowercased(), revision: revision,
                value: record.relatedPluginIdentifiers, sourceRecordIDs: record.relatedPluginIdentifiers,
                correlationID: marker.scanID, updatedAt: record.analyzedAt)
        }
    }
    public func find(bundleIdentifier: String) async throws -> E4ApplicationTargetRecord? {
        guard let record = try await repository.find(bundleIdentifier: bundleIdentifier) else { return nil }
        let key = bundleIdentifier.lowercased()
        let inventory = try await inventoryReader.read(.init(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
            kind: .inventoryApplication, entityID: key, limit: 1))
        let snapshots = try await inventoryReader.read(.init(requester: .e4ApplicationAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let current = inventory.first, current.id == record.sourceInventoryRecordID,
              let snapshot = snapshots.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: snapshot.payload),
              marker.scanID == record.inventoryScanID, marker.isAuthoritative, marker.isComplete,
              marker.applicationIdentifiers.contains(key) else { return nil }
        return record
    }
}
public enum E4ApplicationAnalysisError: Error { case applicationNotFound, inventorySnapshotUnavailable, invalidBinaryRequestSet, binaryIdentityMismatch }
