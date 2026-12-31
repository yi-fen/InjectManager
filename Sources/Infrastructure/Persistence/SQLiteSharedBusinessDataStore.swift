import Foundation
import CSQLite

public actor SQLiteSharedBusinessDataStore: SharedBusinessDataStore, SharedBusinessDataLifecycleManaging {
    private var db: OpaquePointer?
    public init(databaseURL: URL) throws {
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        guard sqlite3_open_v2(databaseURL.path, &db, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            throw SharedBusinessDataPersistenceError.open
        }
        sqlite3_busy_timeout(db, 5000)
        try Self.exec(db, """
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS shared_business_data_schema(version INTEGER PRIMARY KEY, applied_at REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS shared_business_records(
          record_id TEXT PRIMARY KEY, kind TEXT NOT NULL, owner TEXT NOT NULL, entity_id TEXT NOT NULL,
          schema_version INTEGER NOT NULL, revision INTEGER NOT NULL, created_at REAL NOT NULL,
          updated_at REAL NOT NULL, provenance_json BLOB NOT NULL, payload BLOB NOT NULL,
          payload_sha256 TEXT NOT NULL, UNIQUE(owner,kind,entity_id,revision));
        CREATE INDEX IF NOT EXISTS shared_business_records_lookup ON shared_business_records(owner,kind,entity_id,revision);
        CREATE TABLE IF NOT EXISTS shared_business_invalidations(
          event_id TEXT PRIMARY KEY, source_owner TEXT NOT NULL, source_kind TEXT NOT NULL,
          source_entity_id TEXT NOT NULL, source_revision INTEGER NOT NULL, consumer TEXT NOT NULL,
          reason TEXT NOT NULL, created_at REAL NOT NULL, acknowledged INTEGER NOT NULL DEFAULT 0,
          UNIQUE(source_owner,source_kind,source_entity_id,source_revision,consumer));
        CREATE INDEX IF NOT EXISTS shared_business_invalidations_pending ON shared_business_invalidations(consumer,acknowledged,created_at);
        INSERT OR IGNORE INTO shared_business_data_schema(version,applied_at) VALUES(1,strftime('%s','now'));
        INSERT OR IGNORE INTO shared_business_data_schema(version,applied_at) VALUES(2,strftime('%s','now'));
        """)
    }
    deinit { if let db { sqlite3_close(db) } }

    public func publish(_ record: SharedBusinessDataRecord, as owner: BusinessDataDomain) async throws {
        guard owner == record.owner, record.kind.owner == owner,
              record.provenance.producer == owner,
              let contract = BusinessDataContractCatalog.descriptor(for: record.kind),
              contract.schemaVersion == record.schemaVersion, record.hasValidIntegrity else {
            throw SharedBusinessDataError.ownerMismatch
        }
        let provenance = try JSONEncoder().encode(record.provenance)
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let existing = try prepare("SELECT revision,payload_sha256 FROM shared_business_records WHERE owner=? AND kind=? AND entity_id=? ORDER BY revision DESC LIMIT 1")
            Self.bind(owner.rawValue, existing, 1); Self.bind(record.kind.rawValue, existing, 2); Self.bind(record.entityID, existing, 3)
            let existingStep = sqlite3_step(existing)
            if existingStep == SQLITE_ROW {
                let current = UInt64(sqlite3_column_int64(existing, 0)); let digest = Self.string(existing, 1)
                sqlite3_finalize(existing)
                guard record.revision > current else {
                    if record.revision == current && digest == record.payloadSHA256 { try Self.exec(db, "COMMIT;"); return }
                    throw SharedBusinessDataPersistenceError.staleRevision
                }
            } else {
                sqlite3_finalize(existing)
                guard existingStep == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.query }
            }
            let statement = try prepare("INSERT INTO shared_business_records(record_id,kind,owner,entity_id,schema_version,revision,created_at,updated_at,provenance_json,payload,payload_sha256) VALUES(?,?,?,?,?,?,?,?,?,?,?)")
            defer { sqlite3_finalize(statement) }
            Self.bind(record.id, statement, 1); Self.bind(record.kind.rawValue, statement, 2); Self.bind(owner.rawValue, statement, 3)
            Self.bind(record.entityID, statement, 4); sqlite3_bind_int(statement, 5, Int32(record.schemaVersion))
            sqlite3_bind_int64(statement, 6, sqlite3_int64(record.revision)); sqlite3_bind_double(statement, 7, record.createdAt.timeIntervalSince1970)
            sqlite3_bind_double(statement, 8, record.updatedAt.timeIntervalSince1970)
            Self.bind(provenance, statement, 9); Self.bind(record.payload, statement, 10); Self.bind(record.payloadSHA256, statement, 11)
            guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
            try enqueueInvalidations(for: record)
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func read(_ query: SharedBusinessDataQuery) async throws -> [SharedBusinessDataRecord] {
        var sql = "SELECT record_id,kind,owner,entity_id,schema_version,revision,created_at,updated_at,provenance_json,payload,payload_sha256 FROM shared_business_records WHERE 1=1"
        if query.owner != nil { sql += " AND owner=?" }; if query.kind != nil { sql += " AND kind=?" }
        if query.entityID != nil { sql += " AND entity_id=?" }; if query.minimumRevision != nil { sql += " AND revision>=?" }
        if !query.includeHistory {
            sql += " AND revision=(SELECT MAX(latest.revision) FROM shared_business_records latest WHERE latest.owner=shared_business_records.owner AND latest.kind=shared_business_records.kind AND latest.entity_id=shared_business_records.entity_id)"
        }
        if query.afterUpdatedAt != nil && query.afterRecordID != nil {
            sql += " AND (updated_at < ? OR (updated_at = ? AND record_id > ?))"
        }
        sql += " ORDER BY updated_at DESC,record_id ASC LIMIT ?"
        let statement = try prepare(sql); defer { sqlite3_finalize(statement) }
        var index: Int32 = 1
        if let owner = query.owner { Self.bind(owner.rawValue, statement, index); index += 1 }
        if let kind = query.kind { Self.bind(kind.rawValue, statement, index); index += 1 }
        if let entityID = query.entityID { Self.bind(entityID, statement, index); index += 1 }
        if let revision = query.minimumRevision { sqlite3_bind_int64(statement, index, sqlite3_int64(revision)); index += 1 }
        if let cursorDate = query.afterUpdatedAt, let cursorID = query.afterRecordID {
            sqlite3_bind_double(statement, index, cursorDate.timeIntervalSince1970); index += 1
            sqlite3_bind_double(statement, index, cursorDate.timeIntervalSince1970); index += 1
            Self.bind(cursorID, statement, index); index += 1
        }
        sqlite3_bind_int(statement, index, Int32(query.limit))
        var records: [SharedBusinessDataRecord] = []
        var stepResult = sqlite3_step(statement)
        while stepResult == SQLITE_ROW {
            guard let kind = SharedBusinessRecordKind(rawValue: Self.string(statement, 1)),
                  let owner = BusinessDataDomain(rawValue: Self.string(statement, 2)),
                  let provenanceData = Self.data(statement, 8), let payload = Self.data(statement, 9),
                  let provenance = try? JSONDecoder().decode(BusinessDataProvenance.self, from: provenanceData) else {
                throw SharedBusinessDataPersistenceError.corruptRecord
            }
            let record = SharedBusinessDataRecord(id: Self.string(statement, 0), kind: kind, entityID: Self.string(statement, 3),
                schemaVersion: Int(sqlite3_column_int(statement, 4)), revision: UInt64(sqlite3_column_int64(statement, 5)),
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 6)),
                updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 7)), provenance: provenance, payload: payload)
            guard record.owner == owner, record.payloadSHA256 == Self.string(statement, 10), record.hasValidIntegrity,
                  let descriptor = BusinessDataContractCatalog.descriptor(for: record.kind),
                  descriptor.owner == record.owner, descriptor.schemaVersion == record.schemaVersion else {
                throw SharedBusinessDataError.integrityFailure
            }
            records.append(record)
            stepResult = sqlite3_step(statement)
        }
        guard stepResult == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.query }
        return records
    }

    public func pendingInvalidations(for consumer: BusinessDataDomain, limit: Int = 500) async throws -> [SharedBusinessDataInvalidation] {
        let statement = try prepare("SELECT event_id,source_owner,source_kind,source_entity_id,source_revision,consumer,reason,created_at,acknowledged FROM shared_business_invalidations WHERE consumer=? AND acknowledged=0 ORDER BY created_at,event_id LIMIT ?")
        defer { sqlite3_finalize(statement) }
        Self.bind(consumer.rawValue, statement, 1); sqlite3_bind_int(statement, 2, Int32(min(max(limit, 1), 10_000)))
        var result: [SharedBusinessDataInvalidation] = []; var step = sqlite3_step(statement)
        while step == SQLITE_ROW {
            guard let owner = BusinessDataDomain(rawValue: Self.string(statement, 1)),
                  let kind = SharedBusinessRecordKind(rawValue: Self.string(statement, 2)),
                  let target = BusinessDataDomain(rawValue: Self.string(statement, 5)) else { throw SharedBusinessDataPersistenceError.corruptRecord }
            result.append(.init(id: Self.string(statement, 0), sourceOwner: owner, sourceKind: kind,
                sourceEntityID: Self.string(statement, 3), sourceRevision: UInt64(sqlite3_column_int64(statement, 4)),
                consumer: target, reason: Self.string(statement, 6),
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 7)),
                isAcknowledged: sqlite3_column_int(statement, 8) != 0))
            step = sqlite3_step(statement)
        }
        guard step == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.query }
        return result
    }

    public func acknowledgeInvalidation(id: String, consumer: BusinessDataDomain) async throws {
        let statement = try prepare("UPDATE shared_business_invalidations SET acknowledged=1 WHERE event_id=? AND consumer=? AND acknowledged=0")
        defer { sqlite3_finalize(statement) }; Self.bind(id, statement, 1); Self.bind(consumer.rawValue, statement, 2)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
    }

    public func lifecycleIntegrityCheck() async throws -> Bool {
        let statement = try prepare("PRAGMA integrity_check"); defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { return false }
        return Self.string(statement, 0) == "ok"
    }

    private func enqueueInvalidations(for record: SharedBusinessDataRecord) throws {
        let consumers = Self.dependentConsumers(of: record.kind)
        guard !consumers.isEmpty else { return }
        let sql = "INSERT OR IGNORE INTO shared_business_invalidations(event_id,source_owner,source_kind,source_entity_id,source_revision,consumer,reason,created_at,acknowledged) VALUES(?,?,?,?,?,?,?,?,0)"
        let statement = try prepare(sql); defer { sqlite3_finalize(statement) }
        for consumer in consumers {
            sqlite3_reset(statement); sqlite3_clear_bindings(statement)
            let id = "invalidate:\(record.kind.rawValue):\(record.entityID):r\(record.revision):\(consumer.rawValue)"
            Self.bind(id, statement, 1); Self.bind(record.owner.rawValue, statement, 2)
            Self.bind(record.kind.rawValue, statement, 3); Self.bind(record.entityID, statement, 4)
            sqlite3_bind_int64(statement, 5, sqlite3_int64(record.revision)); Self.bind(consumer.rawValue, statement, 6)
            Self.bind("\(record.owner.rawValue) authoritative projection changed; dependent conclusions require freshness revalidation", statement, 7)
            sqlite3_bind_double(statement, 8, record.updatedAt.timeIntervalSince1970)
            guard sqlite3_step(statement) == SQLITE_DONE else { throw SharedBusinessDataPersistenceError.write }
        }
    }

    private static func dependentConsumers(of kind: SharedBusinessRecordKind) -> [BusinessDataDomain] {
        switch kind {
        case .inputIdentity, .payloadExtraction, .inputAnalysis:
            return [.e2Conversion, .e3PluginAnalysis, .e4ApplicationAnalysis, .e6InstallationDeployment, .e8Inventory]
        case .conversionResult: return [.e6InstallationDeployment, .e8Inventory, .e9Repository]
        case .pluginIdentity, .pluginAnalysis, .pluginAdmission: return [.e5CompatibilityConfiguration, .e6InstallationDeployment]
        case .applicationTarget, .applicationRelationship: return [.e5CompatibilityConfiguration, .e6InstallationDeployment]
        case .plistGeneration, .filterConfiguration: return [.e6InstallationDeployment]
        case .installationReceipt, .deploymentState, .managedPackageIdentity: return [.e8Inventory, .e9Repository]
        case .environmentProfile, .injectionFramework: return [.e5CompatibilityConfiguration, .e6InstallationDeployment]
        case .inventoryPackage, .inventoryPlugin, .inventoryComponent, .inventoryApplication, .inventoryUserPolicy, .inventorySnapshot: return [.e3PluginAnalysis, .e4ApplicationAnalysis, .e5CompatibilityConfiguration, .e6InstallationDeployment, .e9Repository]
        case .inventoryPrivateSettings: return [.e1InputProcessing, .e2Conversion, .e3PluginAnalysis, .e4ApplicationAnalysis, .e5CompatibilityConfiguration, .e6InstallationDeployment, .e7EnvironmentManagement, .e9Repository]
        case .inventoryFilterPolicyBaseline, .inventoryFilterPolicyState: return [.e5CompatibilityConfiguration]
        // E9 catalog and association projections are E9-owned derived outputs. They do not
        // invalidate E8; E9 refresh is driven by its own durable catalog outbox and E8 input changes.
        case .repositoryDefinition, .remoteCatalogPackage, .localPackageAssociation: return []
        }
    }

    private func prepare(_ sql: String) throws -> OpaquePointer {
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SharedBusinessDataPersistenceError.query }
        return statement
    }
    private static func exec(_ db: OpaquePointer?, _ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw SharedBusinessDataPersistenceError.transaction }
    }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private static func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) {
        sqlite3_bind_text(statement, index, value, -1, transient)
    }
    private static func bind(_ value: Data, _ statement: OpaquePointer, _ index: Int32) {
        _ = value.withUnsafeBytes { sqlite3_bind_blob(statement, index, $0.baseAddress, Int32(value.count), transient) }
    }
    private static func string(_ statement: OpaquePointer, _ column: Int32) -> String {
        guard let pointer = sqlite3_column_text(statement, column) else { return "" }; return String(cString: pointer)
    }
    private static func data(_ statement: OpaquePointer, _ column: Int32) -> Data? {
        guard let bytes = sqlite3_column_blob(statement, column) else { return nil }
        return Data(bytes: bytes, count: Int(sqlite3_column_bytes(statement, column)))
    }
}

public enum SharedBusinessDataPersistenceError: Error {
    case open, query, write, transaction, corruptRecord, staleRevision
}
