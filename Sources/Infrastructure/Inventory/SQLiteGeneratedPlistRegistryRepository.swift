import Foundation
import CSQLite

/// Build38-compatible SQLite provenance store, sharing the application's primary database.
public actor SQLiteGeneratedPlistRegistryRepository: GeneratedPlistRegistryPersisting, GeneratedPlistFreshnessManaging, BusinessDataRecoveryOutcomeRecording {
    private var db: OpaquePointer?
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    public init(databaseURL: URL) throws {
        let parent = databaseURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        guard sqlite3_open(databaseURL.path, &db) == SQLITE_OK, let db else {
            throw GeneratedPlistRegistryError.corruptRegistry
        }
        let sql = """
        CREATE TABLE IF NOT EXISTS generated_plist_invalidation (
            record_id TEXT PRIMARY KEY NOT NULL,
            is_stale INTEGER NOT NULL DEFAULT 1,
            reason TEXT NOT NULL,
            source_event_id TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS generated_plist_recovery_outcomes (
            event_id TEXT PRIMARY KEY NOT NULL,
            outcome TEXT NOT NULL,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS generated_plist_records (
            record_id TEXT PRIMARY KEY NOT NULL,
            component_relative_path TEXT NOT NULL,
            component_sha256 TEXT NOT NULL,
            plist_relative_path TEXT NOT NULL,
            plist_sha256 TEXT NOT NULL,
            target_bundle_id TEXT NOT NULL,
            generator_version TEXT NOT NULL,
            analysis_evidence_id TEXT NOT NULL,
            manifest_schema_version INTEGER NOT NULL,
            created_at REAL NOT NULL,
            UNIQUE(component_sha256, target_bundle_id)
        );
        """
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else {
            sqlite3_close(db); self.db = nil; throw GeneratedPlistRegistryError.corruptRegistry
        }
    }

    deinit { if let db { sqlite3_close(db) } }

    public func snapshot() async throws -> GeneratedPlistRegistrySnapshot {
        let handle = try requireDB()
        let sql = "SELECT r.record_id,r.component_relative_path,r.component_sha256,r.plist_relative_path,r.plist_sha256,r.target_bundle_id,r.generator_version,r.analysis_evidence_id,r.manifest_schema_version,r.created_at,COALESCE(i.is_stale,0) FROM generated_plist_records r LEFT JOIN generated_plist_invalidation i ON i.record_id=r.record_id ORDER BY r.created_at;"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK, let rows = statement else {
            throw GeneratedPlistRegistryError.corruptRegistry
        }
        defer { sqlite3_finalize(rows) }
        var records: [GeneratedPlistRegistryRecord] = []
        while true {
            let result = sqlite3_step(rows)
            if result == SQLITE_DONE { break }
            guard result == SQLITE_ROW else { throw GeneratedPlistRegistryError.corruptRegistry }
            records.append(.init(recordIdentifier: text(rows, 0), componentRelativePath: text(rows, 1),
                componentSHA256: text(rows, 2), plistRelativePath: text(rows, 3), plistSHA256: text(rows, 4),
                targetBundleIdentifier: text(rows, 5), generatorVersion: text(rows, 6),
                analysisEvidenceIdentifier: text(rows, 7), manifestSchemaVersion: Int(sqlite3_column_int(rows, 8)),
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(rows, 9)), isStale: sqlite3_column_int(rows, 10) != 0))
        }
        return GeneratedPlistRegistrySnapshot(records: records)
    }

    public func insert(_ record: GeneratedPlistRegistryRecord) async throws {
        let handle = try requireDB()
        let lookupSQL = "SELECT record_id,component_relative_path,component_sha256,plist_relative_path,plist_sha256,target_bundle_id,generator_version,analysis_evidence_id,manifest_schema_version,created_at FROM generated_plist_records WHERE component_sha256=? AND target_bundle_id=? LIMIT 1;"
        var lookup: OpaquePointer?
        guard sqlite3_prepare_v2(handle, lookupSQL, -1, &lookup, nil) == SQLITE_OK, let existing = lookup else {
            throw GeneratedPlistRegistryError.corruptRegistry
        }
        bind(record.componentSHA256, existing, 1); bind(record.targetBundleIdentifier, existing, 2)
        let lookupResult = sqlite3_step(existing)
        let found = lookupResult == SQLITE_ROW
        if lookupResult != SQLITE_ROW && lookupResult != SQLITE_DONE {
            sqlite3_finalize(existing); throw GeneratedPlistRegistryError.corruptRegistry
        }
        if found {
            let old = GeneratedPlistRegistryRecord(recordIdentifier: text(existing, 0), componentRelativePath: text(existing, 1),
                componentSHA256: text(existing, 2), plistRelativePath: text(existing, 3), plistSHA256: text(existing, 4),
                targetBundleIdentifier: text(existing, 5), generatorVersion: text(existing, 6),
                analysisEvidenceIdentifier: text(existing, 7), manifestSchemaVersion: Int(sqlite3_column_int(existing, 8)),
                createdAt: Date(timeIntervalSince1970: sqlite3_column_double(existing, 9)))
            sqlite3_finalize(existing)
            let sameProvenance = old.componentRelativePath == record.componentRelativePath &&
                old.componentSHA256 == record.componentSHA256 && old.plistRelativePath == record.plistRelativePath &&
                old.plistSHA256 == record.plistSHA256 && old.targetBundleIdentifier == record.targetBundleIdentifier &&
                old.generatorVersion == record.generatorVersion && old.analysisEvidenceIdentifier == record.analysisEvidenceIdentifier &&
                old.manifestSchemaVersion == record.manifestSchemaVersion
            guard sameProvenance else { throw GeneratedPlistRegistryError.conflictingRecord }
            return
        }
        sqlite3_finalize(existing)
        let insertSQL = "INSERT INTO generated_plist_records(record_id,component_relative_path,component_sha256,plist_relative_path,plist_sha256,target_bundle_id,generator_version,analysis_evidence_id,manifest_schema_version,created_at) VALUES(?,?,?,?,?,?,?,?,?,?);"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, insertSQL, -1, &statement, nil) == SQLITE_OK, let row = statement else {
            throw GeneratedPlistRegistryError.corruptRegistry
        }
        defer { sqlite3_finalize(row) }
        let values = [record.recordIdentifier, record.componentRelativePath, record.componentSHA256, record.plistRelativePath,
                      record.plistSHA256, record.targetBundleIdentifier, record.generatorVersion, record.analysisEvidenceIdentifier]
        for (index, value) in values.enumerated() { bind(value, row, Int32(index + 1)) }
        sqlite3_bind_int(row, 9, Int32(record.manifestSchemaVersion))
        sqlite3_bind_double(row, 10, record.createdAt.timeIntervalSince1970)
        guard sqlite3_step(row) == SQLITE_DONE else { throw GeneratedPlistRegistryError.corruptRegistry }
    }

    public func markAllStale(reason: String, sourceEventID: String) async throws {
        let handle = try requireDB()
        let sql = "INSERT INTO generated_plist_invalidation(record_id,is_stale,reason,source_event_id,updated_at) SELECT record_id,1,?,?,? FROM generated_plist_records WHERE 1 ON CONFLICT(record_id) DO UPDATE SET is_stale=1,reason=excluded.reason,source_event_id=excluded.source_event_id,updated_at=excluded.updated_at"
        var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw GeneratedPlistRegistryError.corruptRegistry }
        defer { sqlite3_finalize(statement) }; bind(reason, statement, 1); bind(sourceEventID, statement, 2); sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw GeneratedPlistRegistryError.corruptRegistry }
    }

    public func markStale(recordIdentifier: String, reason: String, sourceEventID: String) async throws {
        let handle = try requireDB(); var statement: OpaquePointer?
        let sql = "INSERT INTO generated_plist_invalidation(record_id,is_stale,reason,source_event_id,updated_at) SELECT record_id,1,?,?,? FROM generated_plist_records WHERE record_id=? ON CONFLICT(record_id) DO UPDATE SET is_stale=1,reason=excluded.reason,source_event_id=excluded.source_event_id,updated_at=excluded.updated_at;"
        guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw GeneratedPlistRegistryError.corruptRegistry }
        defer { sqlite3_finalize(statement) }
        bind(reason, statement, 1); bind(sourceEventID, statement, 2)
        sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970); bind(recordIdentifier, statement, 4)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw GeneratedPlistRegistryError.corruptRegistry }
    }

    public func markValidated(recordIdentifier: String) async throws {
        let handle = try requireDB(); var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "DELETE FROM generated_plist_invalidation WHERE record_id=?", -1, &statement, nil) == SQLITE_OK, let statement else { throw GeneratedPlistRegistryError.corruptRegistry }
        defer { sqlite3_finalize(statement) }; bind(recordIdentifier, statement, 1)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw GeneratedPlistRegistryError.corruptRegistry }
    }

    public func staleRecordIdentifiers() async throws -> [String] {
        let handle = try requireDB(); var statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "SELECT record_id FROM generated_plist_invalidation WHERE is_stale=1 ORDER BY record_id", -1, &statement, nil) == SQLITE_OK, let statement else { throw GeneratedPlistRegistryError.corruptRegistry }
        defer { sqlite3_finalize(statement) }; var values: [String] = []
        while true { let rc = sqlite3_step(statement); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw GeneratedPlistRegistryError.corruptRegistry }; values.append(text(statement, 0)) }
        return values
    }

    public func recordRecoveryOutcome(eventID: String, outcome: BusinessDataRecoveryOutcome) async throws {
        let handle = try requireDB()
        guard !eventID.isEmpty else { throw GeneratedPlistRegistryError.corruptRegistry }
        var statement: OpaquePointer?
        let sql = "INSERT INTO generated_plist_recovery_outcomes(event_id,outcome,updated_at) VALUES(?,?,?) ON CONFLICT(event_id) DO UPDATE SET outcome=excluded.outcome,updated_at=excluded.updated_at"
        guard sqlite3_prepare_v2(handle, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            throw GeneratedPlistRegistryError.corruptRegistry
        }
        defer { sqlite3_finalize(statement) }; bind(eventID, statement, 1); bind(outcome.rawValue, statement, 2)
        sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw GeneratedPlistRegistryError.corruptRegistry }
    }

    private func requireDB() throws -> OpaquePointer {
        guard let db else { throw GeneratedPlistRegistryError.corruptRegistry }; return db
    }
    private func text(_ statement: OpaquePointer, _ index: Int32) -> String {
        guard let value = sqlite3_column_text(statement, index) else { return "" }
        return String(cString: value)
    }
    private func bind(_ value: String, _ statement: OpaquePointer, _ index: Int32) {
        sqlite3_bind_text(statement, index, value, -1, Self.transient)
    }
}
