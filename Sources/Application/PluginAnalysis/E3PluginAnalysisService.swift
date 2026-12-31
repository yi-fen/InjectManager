import Foundation

/// E3 interprets E8 plugin identity plus BIC facts; it never mutates E8 inventory or BIC evidence.
public struct E3PluginAnalysisService: Sendable {
    private let repository: any E3PluginAnalysisRepository
    private let inventoryReader: BusinessDataDomainReader
    private let binary: E3PluginBinaryEvidenceUseCase
    private let publisher: BusinessDataRepositoryPublisherAdapter
    public init(repository: any E3PluginAnalysisRepository, inventoryReader: BusinessDataDomainReader,
                binary: E3PluginBinaryEvidenceUseCase, publisher: BusinessDataRepositoryPublisherAdapter) {
        self.repository = repository; self.inventoryReader = inventoryReader; self.binary = binary; self.publisher = publisher
    }
    public func analyze(pluginIdentifier: String, binaryRequests: [BinaryAnalysisRequest], now: Date = .now) async throws -> E3PluginAnalysisRecord {
        let query = SharedBusinessDataQuery(requester: .e3PluginAnalysis, owner: .e8Inventory, kind: .inventoryPlugin, entityID: pluginIdentifier, limit: 1)
        guard let projection = try await inventoryReader.read(query).first,
              let plugin = try? JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: projection.payload) else { throw E3PluginAnalysisError.pluginNotFound }
        let markerRows = try await inventoryReader.read(.init(requester: .e3PluginAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let markerRow = markerRows.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRow.payload),
              marker.scanID == projection.provenance.correlationID,
              marker.isAuthoritative, marker.isComplete,
              marker.pluginIdentifiers.contains(plugin.identifier) else { throw E3PluginAnalysisError.inventorySnapshotUnavailable }
        guard !binaryRequests.isEmpty, binaryRequests.count <= max(1, plugin.components.count) else { throw E3PluginAnalysisError.invalidBinaryRequestSet }
        let componentPaths = Set(plugin.components.map { URL(fileURLWithPath: $0.path).standardizedFileURL.path })
        guard binaryRequests.allSatisfy({ componentPaths.contains(URL(fileURLWithPath: $0.relativePath).standardizedFileURL.path) || componentPaths.contains(URL(fileURLWithPath: $0.inputID).standardizedFileURL.path) }) else {
            throw E3PluginAnalysisError.binaryIdentityMismatch
        }
        var reports: [BinaryEvidenceReport] = []; for request in binaryRequests { reports.append(try await binary.execute(request)) }
        let identity = E3PluginIdentityRecord(id: plugin.identifier, pluginIdentifier: plugin.identifier,
            displayName: plugin.displayName, packageGroupIdentifier: plugin.packageGroupIdentifier,
            componentIdentifiers: plugin.components.map(\.id).sorted(), sourceInventoryRecordID: projection.id)
        let record = E3PluginAnalysisRecord(id: plugin.identifier, pluginIdentifier: plugin.identifier, displayName: plugin.displayName,
            packageGroupIdentifier: plugin.packageGroupIdentifier, componentIdentifiers: plugin.components.map(\.id).sorted(),
            sourceInventoryRecordID: projection.id, inventoryScanID: marker.scanID,
            binaryEvidenceReferences: reports.map(BinaryEvidenceReference.init(report:)), diagnostics: reports.flatMap(\.diagnostics),
            analysisVersion: "E3-plugin-analysis/1", analyzedAt: now,
            admissionAssessment: E3PluginAdmissionAssessment(status: reports.allSatisfy { $0.availableCapabilities.contains(.machOHeader) && $0.availableCapabilities.contains(.loadCommands) } ? .requiresCompatibilityEvaluation : .insufficientBinaryEvidence,
                reasons: reports.allSatisfy { $0.availableCapabilities.contains(.machOHeader) && $0.availableCapabilities.contains(.loadCommands) } ? ["二进制身份与结构证据已形成；仍需 E5/E7 兼容性评估，不能视为安装许可。"] : ["Mach-O Header 或 Load Commands 证据不完整。"]))
        let revision = UInt64(max(1, now.timeIntervalSince1970 * 1_000)); try await repository.save(record, revision: revision)
        try await publisher.publish(kind: .pluginIdentity, entityID: plugin.identifier, revision: revision, value: identity,
            sourceRecordIDs: [projection.id], correlationID: plugin.identifier, updatedAt: now)
        try await publisher.publish(kind: .pluginAnalysis, entityID: plugin.identifier, revision: revision, value: record,
            sourceRecordIDs: reports.compactMap(\.contentSHA256), correlationID: plugin.identifier, updatedAt: now)
        try await publisher.publish(kind: .pluginAdmission, entityID: plugin.identifier, revision: revision,
            value: record.admissionAssessment, sourceRecordIDs: [plugin.identifier], correlationID: plugin.identifier, updatedAt: now)
        return record
    }
    public func republishPersistedRecords() async throws {
        let markerRows = try await inventoryReader.read(.init(requester: .e3PluginAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let markerRow = markerRows.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: markerRow.payload),
              marker.isAuthoritative, marker.isComplete else { return }
        for record in try await repository.all() where record.inventoryScanID == marker.scanID && marker.pluginIdentifiers.contains(record.pluginIdentifier) {
            let rows = try await inventoryReader.read(.init(requester: .e3PluginAnalysis, owner: .e8Inventory,
                kind: .inventoryPlugin, entityID: record.pluginIdentifier, limit: 1))
            guard let source = rows.first, source.id == record.sourceInventoryRecordID,
                  source.provenance.correlationID == marker.scanID,
                  let plugin = try? JSONDecoder.businessDataDecoder.decode(InventoryPlugin.self, from: source.payload),
                  plugin.identifier == record.pluginIdentifier,
                  plugin.components.map(\.id).sorted() == record.componentIdentifiers else { continue }
            let identity = E3PluginIdentityRecord(id: record.id, pluginIdentifier: record.pluginIdentifier,
                displayName: record.displayName, packageGroupIdentifier: record.packageGroupIdentifier,
                componentIdentifiers: record.componentIdentifiers, sourceInventoryRecordID: source.id)
            let revision = UInt64(max(1, record.analyzedAt.timeIntervalSince1970 * 1_000))
            try await publisher.publish(kind: .pluginIdentity, entityID: record.pluginIdentifier, revision: revision,
                value: identity, sourceRecordIDs: [source.id], correlationID: marker.scanID, updatedAt: record.analyzedAt)
            try await publisher.publish(kind: .pluginAnalysis, entityID: record.pluginIdentifier, revision: revision,
                value: record, sourceRecordIDs: record.binaryEvidenceReferences.map(\.contentSHA256), correlationID: marker.scanID, updatedAt: record.analyzedAt)
            try await publisher.publish(kind: .pluginAdmission, entityID: record.pluginIdentifier, revision: revision,
                value: record.admissionAssessment, sourceRecordIDs: [record.pluginIdentifier], correlationID: marker.scanID, updatedAt: record.analyzedAt)
        }
    }
    public func find(pluginIdentifier: String) async throws -> E3PluginAnalysisRecord? {
        guard let record = try await repository.find(pluginIdentifier: pluginIdentifier) else { return nil }
        let inventory = try await inventoryReader.read(.init(requester: .e3PluginAnalysis, owner: .e8Inventory,
            kind: .inventoryPlugin, entityID: pluginIdentifier, limit: 1))
        let snapshots = try await inventoryReader.read(.init(requester: .e3PluginAnalysis, owner: .e8Inventory,
            kind: .inventorySnapshot, entityID: "current", limit: 1))
        guard let current = inventory.first, current.id == record.sourceInventoryRecordID,
              let snapshot = snapshots.first,
              let marker = try? JSONDecoder.businessDataDecoder.decode(E8InventorySnapshotCommit.self, from: snapshot.payload),
              marker.scanID == record.inventoryScanID, marker.isAuthoritative, marker.isComplete,
              marker.pluginIdentifiers.contains(pluginIdentifier) else { return nil }
        return record
    }
}
public enum E3PluginAnalysisError: Error { case pluginNotFound, inventorySnapshotUnavailable, invalidBinaryRequestSet, binaryIdentityMismatch }
