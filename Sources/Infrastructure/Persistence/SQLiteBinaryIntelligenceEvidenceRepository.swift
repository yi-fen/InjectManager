import Foundation
import CSQLite
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Dedicated canonical BIC database. It never shares E8 inventory tables or ownership semantics.
public actor SQLiteBinaryIntelligenceEvidenceRepository: BinaryIntelligenceEvidenceRepository {
    private var database: OpaquePointer?
    public init(databaseURL: URL) throws {
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var handle: OpaquePointer?
        let flags = SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX
        guard sqlite3_open_v2(databaseURL.path, &handle, flags, nil) == SQLITE_OK, let handle else {
            let message = handle.map { String(cString: sqlite3_errmsg($0)) } ?? "sqlite3_open_v2 failed"
            if let handle { sqlite3_close(handle) }
            throw SQLiteBinaryIntelligenceEvidenceRepositoryError.open(message)
        }
        database = handle
        sqlite3_busy_timeout(handle, 5_000)
        try Self.exec(handle, "PRAGMA journal_mode=WAL;")
        try Self.exec(handle, "PRAGMA synchronous=FULL;")
        try Self.exec(handle, "PRAGMA foreign_keys=ON;")
        try Self.exec(handle, "PRAGMA trusted_schema=OFF;")
        try Self.exec(handle, "CREATE TABLE IF NOT EXISTS bic_schema_migrations(version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);")
        try Self.exec(handle, """
        CREATE TABLE IF NOT EXISTS bic_evidence_records (
            record_id TEXT PRIMARY KEY NOT NULL,
            domain TEXT NOT NULL,
            content_sha256 TEXT NOT NULL CHECK(length(content_sha256)=64),
            analyzer_version TEXT NOT NULL,
            schema_version INTEGER NOT NULL CHECK(schema_version > 0),
            capabilities_json BLOB NOT NULL,
            analyzed_at REAL NOT NULL,
            expires_at REAL NOT NULL,
            payload BLOB NOT NULL,
            UNIQUE(domain, content_sha256, analyzer_version, schema_version, capabilities_json)
        );
        CREATE INDEX IF NOT EXISTS idx_bic_evidence_lookup
          ON bic_evidence_records(domain, content_sha256, analyzer_version, schema_version, expires_at);
        CREATE INDEX IF NOT EXISTS idx_bic_evidence_expiry ON bic_evidence_records(expires_at);
        INSERT OR IGNORE INTO bic_schema_migrations(version, applied_at) VALUES(1, strftime('%s','now'));
        """)
        // Build78-R1 migration: mark Build77 TTL rows as legacyTTL quarantine. Current reads
        // only serve identityValidated rows; legacy rows are retained solely until expiry cleanup.
        var migrationStatement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "SELECT 1 FROM bic_schema_migrations WHERE version=2 LIMIT 1;", -1, &migrationStatement, nil) == SQLITE_OK,
              let migration = migrationStatement else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(String(cString: sqlite3_errmsg(handle))) }
        let hasR1 = sqlite3_step(migration) == SQLITE_ROW
        sqlite3_finalize(migration)
        if !hasR1 {
            try Self.exec(handle, "BEGIN IMMEDIATE;")
            do {
                try Self.exec(handle, """
                ALTER TABLE bic_evidence_records ADD COLUMN freshness_mode TEXT NOT NULL DEFAULT 'legacyTTL';
                ALTER TABLE bic_evidence_records ADD COLUMN scan_session_id TEXT;
                ALTER TABLE bic_evidence_records ADD COLUMN scan_session_started_at REAL;
                ALTER TABLE bic_evidence_records ADD COLUMN target_identity TEXT;
                ALTER TABLE bic_evidence_records ADD COLUMN evidence_source TEXT NOT NULL DEFAULT 'legacy';
                ALTER TABLE bic_evidence_records ADD COLUMN generation INTEGER NOT NULL DEFAULT 1;
                ALTER TABLE bic_evidence_records ADD COLUMN invalidated_at REAL;
                ALTER TABLE bic_evidence_records ADD COLUMN invalidation_reason TEXT;
                CREATE INDEX IF NOT EXISTS idx_bic_evidence_identity_validity
                  ON bic_evidence_records(domain, content_sha256, analyzer_version, schema_version, freshness_mode, invalidated_at);
                INSERT INTO bic_schema_migrations(version, applied_at) VALUES(2, strftime('%s','now'));
                """)
                try Self.exec(handle, "COMMIT;")
            } catch {
                try? Self.exec(handle, "ROLLBACK;")
                throw error
            }
        }
        // Build78-R6: payload integrity and invalidation fencing. A result whose analysis
        // began before an explicit invalidation may never be committed afterward.
        var migration3Statement: OpaquePointer?
        guard sqlite3_prepare_v2(handle, "SELECT 1 FROM bic_schema_migrations WHERE version=3 LIMIT 1;", -1, &migration3Statement, nil) == SQLITE_OK,
              let migration3 = migration3Statement else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(String(cString: sqlite3_errmsg(handle))) }
        let hasR6 = sqlite3_step(migration3) == SQLITE_ROW
        sqlite3_finalize(migration3)
        if !hasR6 {
            try Self.exec(handle, "BEGIN IMMEDIATE;")
            do {
                try Self.exec(handle, """
                ALTER TABLE bic_evidence_records ADD COLUMN payload_sha256 TEXT NOT NULL DEFAULT '';
                CREATE TABLE IF NOT EXISTS bic_content_invalidation_fences (
                    domain TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    invalidated_at REAL NOT NULL,
                    reason TEXT NOT NULL,
                    PRIMARY KEY(domain, content_sha256)
                );
                INSERT INTO bic_schema_migrations(version, applied_at) VALUES(3, strftime('%s','now'));
                """)
                // Backfill cryptographic checksums for every existing canonical payload.
                var readStatement: OpaquePointer?
                guard sqlite3_prepare_v2(handle, "SELECT rowid,payload FROM bic_evidence_records;", -1, &readStatement, nil) == SQLITE_OK,
                      let reader = readStatement else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(String(cString: sqlite3_errmsg(handle))) }
                var payloadRows: [(Int64, Data)] = []
                while sqlite3_step(reader) == SQLITE_ROW {
                    guard let bytes = sqlite3_column_blob(reader, 1) else { continue }
                    payloadRows.append((sqlite3_column_int64(reader, 0), Data(bytes: bytes, count: Int(sqlite3_column_bytes(reader, 1)))))
                }
                sqlite3_finalize(reader)
                for (rowID, payload) in payloadRows {
                    var update: OpaquePointer?
                    guard sqlite3_prepare_v2(handle, "UPDATE bic_evidence_records SET payload_sha256=? WHERE rowid=?;", -1, &update, nil) == SQLITE_OK,
                          let updater = update else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(String(cString: sqlite3_errmsg(handle))) }
                    let checksum = SHA256Hasher.hash(payload)
                    sqlite3_bind_text(updater, 1, checksum, -1, unsafeBitCast(-1, to: sqlite3_destructor_type.self))
                    sqlite3_bind_int64(updater, 2, rowID)
                    let result = sqlite3_step(updater); sqlite3_finalize(updater)
                    guard result == SQLITE_DONE else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(String(cString: sqlite3_errmsg(handle))) }
                }
                try Self.exec(handle, "COMMIT;")
            } catch {
                try? Self.exec(handle, "ROLLBACK;")
                throw error
            }
        }
        try Self.exec(handle, """
        CREATE TABLE IF NOT EXISTS bic_scan_sessions (
            session_id TEXT PRIMARY KEY NOT NULL,
            started_at REAL NOT NULL,
            trigger TEXT NOT NULL
        );
        """)
        _ = chmod(databaseURL.path, mode_t(S_IRUSR | S_IWUSR))
    }
    deinit { if let database { sqlite3_close(database) } }

    public func find(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String, analyzerVersion: String,
                     schemaVersion: Int, requiredCapabilities: Set<BinaryAnalysisCapability>, now: Date) async throws -> BinaryIntelligenceEvidenceRecord? {
        let db = try requireDB()
        let sql = "SELECT capabilities_json, analyzed_at, expires_at, payload, freshness_mode, scan_session_id, scan_session_started_at, target_identity, evidence_source, generation, payload_sha256 FROM bic_evidence_records WHERE domain=? AND content_sha256=? AND analyzer_version=? AND schema_version=? AND invalidated_at IS NULL AND freshness_mode='identityValidated' ORDER BY analyzed_at DESC;"
        let statement = try prepare(db, sql); defer { sqlite3_finalize(statement) }
        bind(domain.rawValue, statement, 1); bind(contentSHA256.lowercased(), statement, 2); bind(analyzerVersion, statement, 3)
        sqlite3_bind_int(statement, 4, Int32(schemaVersion))
        var stepResult: Int32 = SQLITE_OK
        while true {
            stepResult = sqlite3_step(statement)
            if stepResult != SQLITE_ROW { break }
            guard let capsBlob = blob(statement, 0), let payload = blob(statement, 3),
                  let caps = try? JSONDecoder().decode([String].self, from: capsBlob) else {
                throw SQLiteBinaryIntelligenceEvidenceRepositoryError.corruptRecord("invalid capability or payload encoding")
            }
            let storedChecksum = text(statement, 10) ?? ""
            if storedChecksum.isEmpty || SHA256Hasher.hash(payload) != storedChecksum {
                throw SQLiteBinaryIntelligenceEvidenceRepositoryError.integrityMismatch
            }
            let analyzed = Date(timeIntervalSince1970: sqlite3_column_double(statement, 1))
            let capSet = Set(caps.compactMap(BinaryAnalysisCapability.init(rawValue:)))
            guard requiredCapabilities.isSubset(of: capSet) else { continue }
            return BinaryIntelligenceEvidenceRecord(domain: domain, contentSHA256: contentSHA256,
                analyzerVersion: analyzerVersion, schemaVersion: schemaVersion, capabilities: capSet,
                analyzedAt: analyzed, expiresAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 2)), payload: payload,
                freshnessMode: BinaryIntelligenceEvidenceRecord.FreshnessMode(rawValue: text(statement, 4) ?? "legacyTTL") ?? .legacyTTL,
                scanSessionID: text(statement, 5),
                scanSessionStartedAt: sqlite3_column_type(statement, 6) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(statement, 6)),
                targetIdentity: text(statement, 7), evidenceSource: text(statement, 8) ?? "legacy",
                generation: Int(sqlite3_column_int(statement, 9)))
        }
        guard stepResult == SQLITE_DONE else { throw error(db) }
        return nil
    }

    public func findAllCoverage(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String,
                                analyzerVersion: String, schemaVersion: Int, now: Date) async throws -> [BinaryIntelligenceEvidenceRecord] {
        let db = try requireDB()
        let sql = "SELECT capabilities_json, analyzed_at, expires_at, payload, freshness_mode, scan_session_id, scan_session_started_at, target_identity, evidence_source, generation, payload_sha256 FROM bic_evidence_records WHERE domain=? AND content_sha256=? AND analyzer_version=? AND schema_version=? AND invalidated_at IS NULL AND freshness_mode='identityValidated' ORDER BY analyzed_at DESC;"
        let statement = try prepare(db, sql); defer { sqlite3_finalize(statement) }
        bind(domain.rawValue, statement, 1); bind(contentSHA256.lowercased(), statement, 2)
        bind(analyzerVersion, statement, 3); sqlite3_bind_int(statement, 4, Int32(schemaVersion))
        var records: [BinaryIntelligenceEvidenceRecord] = []
        var stepResult: Int32 = SQLITE_OK
        while true {
            stepResult = sqlite3_step(statement)
            if stepResult != SQLITE_ROW { break }
            guard let capsBlob = blob(statement, 0), let payload = blob(statement, 3),
                  let caps = try? JSONDecoder().decode([String].self, from: capsBlob) else {
                throw SQLiteBinaryIntelligenceEvidenceRepositoryError.corruptRecord("invalid capability or payload encoding")
            }
            let storedChecksum = text(statement, 10) ?? ""
            if storedChecksum.isEmpty || SHA256Hasher.hash(payload) != storedChecksum {
                throw SQLiteBinaryIntelligenceEvidenceRepositoryError.integrityMismatch
            }
            let capSet = Set(caps.compactMap(BinaryAnalysisCapability.init(rawValue:)))
            records.append(BinaryIntelligenceEvidenceRecord(domain: domain, contentSHA256: contentSHA256,
                analyzerVersion: analyzerVersion, schemaVersion: schemaVersion, capabilities: capSet,
                analyzedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 1)),
                expiresAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 2)), payload: payload,
                freshnessMode: BinaryIntelligenceEvidenceRecord.FreshnessMode(rawValue: text(statement, 4) ?? "legacyTTL") ?? .legacyTTL,
                scanSessionID: text(statement, 5),
                scanSessionStartedAt: sqlite3_column_type(statement, 6) == SQLITE_NULL ? nil : Date(timeIntervalSince1970: sqlite3_column_double(statement, 6)),
                targetIdentity: text(statement, 7), evidenceSource: text(statement, 8) ?? "legacy",
                generation: Int(sqlite3_column_int(statement, 9))))
        }
        guard stepResult == SQLITE_DONE else { throw error(db) }
        return records
    }

    public func findBestCoverage(domain: BinaryIntelligenceEvidenceRecord.Domain, contentSHA256: String,
                                 analyzerVersion: String, schemaVersion: Int, now: Date) async throws -> BinaryIntelligenceEvidenceRecord? {
        let records = try await findAllCoverage(domain: domain, contentSHA256: contentSHA256,
            analyzerVersion: analyzerVersion, schemaVersion: schemaVersion, now: now)
        return records.max { lhs, rhs in
            lhs.capabilities.count == rhs.capabilities.count ? lhs.analyzedAt < rhs.analyzedAt : lhs.capabilities.count < rhs.capabilities.count
        }
    }

    public func save(_ record: BinaryIntelligenceEvidenceRecord) async throws {
        guard record.freshnessMode == .identityValidated else {
            throw SQLiteBinaryIntelligenceEvidenceRepositoryError.legacyEvidenceWriteRejected
        }
        let db = try requireDB()
        let caps = try JSONEncoder().encode(record.capabilities.map(\.rawValue).sorted())
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let fence = try prepare(db, "SELECT MAX(invalidated_at) FROM bic_content_invalidation_fences WHERE domain IN (?, '*') AND content_sha256 IN (?, '*');")
            bind(record.domain.rawValue, fence, 1); bind(record.contentSHA256, fence, 2)
            let fenceResult = sqlite3_step(fence)
            let invalidatedAt = fenceResult == SQLITE_ROW && sqlite3_column_type(fence, 0) != SQLITE_NULL ? sqlite3_column_double(fence, 0) : 0
            sqlite3_finalize(fence)
            if fenceResult == SQLITE_ROW && record.analyzedAt.timeIntervalSince1970 <= invalidatedAt {
                throw SQLiteBinaryIntelligenceEvidenceRepositoryError.staleAnalysisRejected
            }
            let generationQuery = try prepare(db, "SELECT COALESCE(MAX(generation),0) FROM bic_evidence_records WHERE domain=? AND content_sha256=? AND analyzer_version=? AND schema_version=?;")
            bind(record.domain.rawValue, generationQuery, 1); bind(record.contentSHA256, generationQuery, 2)
            bind(record.analyzerVersion, generationQuery, 3); sqlite3_bind_int(generationQuery, 4, Int32(record.schemaVersion))
            let generation = sqlite3_step(generationQuery) == SQLITE_ROW ? Int(sqlite3_column_int(generationQuery, 0)) + 1 : max(1, record.generation)
            sqlite3_finalize(generationQuery)

            // Keep capability partitions independently. A later partial analysis must never
            // erase evidence produced by another consumer for a disjoint capability set.

            let id = "\(record.domain.rawValue):\(record.contentSHA256):\(record.analyzerVersion):\(record.schemaVersion):\(generation)"
            let statement = try prepare(db, """
                INSERT OR REPLACE INTO bic_evidence_records(record_id,domain,content_sha256,analyzer_version,schema_version,capabilities_json,analyzed_at,expires_at,payload,freshness_mode,scan_session_id,scan_session_started_at,target_identity,evidence_source,generation,invalidated_at,invalidation_reason,payload_sha256)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL,?);
                """)
            bind(id, statement, 1); bind(record.domain.rawValue, statement, 2); bind(record.contentSHA256, statement, 3)
            bind(record.analyzerVersion, statement, 4); sqlite3_bind_int(statement, 5, Int32(record.schemaVersion))
            bind(caps, statement, 6); sqlite3_bind_double(statement, 7, record.analyzedAt.timeIntervalSince1970)
            sqlite3_bind_double(statement, 8, record.expiresAt.timeIntervalSince1970); bind(record.payload, statement, 9)
            bind(record.freshnessMode.rawValue, statement, 10)
            if let session = record.scanSessionID { bind(session, statement, 11) } else { sqlite3_bind_null(statement, 11) }
            if let started = record.scanSessionStartedAt { sqlite3_bind_double(statement, 12, started.timeIntervalSince1970) } else { sqlite3_bind_null(statement, 12) }
            if let target = record.targetIdentity { bind(target, statement, 13) } else { sqlite3_bind_null(statement, 13) }
            bind(record.evidenceSource, statement, 14); sqlite3_bind_int(statement, 15, Int32(generation))
            bind(SHA256Hasher.hash(record.payload), statement, 16)
            let insertResult = sqlite3_step(statement); sqlite3_finalize(statement)
            guard insertResult == SQLITE_DONE else { throw error(db) }
            try Self.exec(db, "COMMIT;")
        } catch {
            try? Self.exec(db, "ROLLBACK;")
            throw error
        }
    }

    public func invalidate(domain: BinaryIntelligenceEvidenceRecord.Domain?, contentSHA256: String?, reason: String, at: Date = .now) async throws {
        let db = try requireDB()
        try Self.exec(db, "BEGIN IMMEDIATE;")
        do {
            let sql = "UPDATE bic_evidence_records SET invalidated_at=?, invalidation_reason=? WHERE invalidated_at IS NULL AND (? IS NULL OR domain=?) AND (? IS NULL OR content_sha256=?);"
            let statement = try prepare(db, sql); defer { sqlite3_finalize(statement) }
            sqlite3_bind_double(statement, 1, at.timeIntervalSince1970); bind(reason, statement, 2)
            if let domain { bind(domain.rawValue, statement, 3); bind(domain.rawValue, statement, 4) }
            else { sqlite3_bind_null(statement, 3); sqlite3_bind_null(statement, 4) }
            if let digest = contentSHA256?.lowercased() { bind(digest, statement, 5); bind(digest, statement, 6) }
            else { sqlite3_bind_null(statement, 5); sqlite3_bind_null(statement, 6) }
            guard sqlite3_step(statement) == SQLITE_DONE else { throw error(db) }
            let fenceDomain = domain?.rawValue ?? "*"
            let fenceDigest = contentSHA256?.lowercased() ?? "*"
            let fence = try prepare(db, "INSERT INTO bic_content_invalidation_fences(domain,content_sha256,invalidated_at,reason) VALUES(?,?,?,?) ON CONFLICT(domain,content_sha256) DO UPDATE SET invalidated_at=MAX(invalidated_at,excluded.invalidated_at), reason=excluded.reason;")
            bind(fenceDomain, fence, 1); bind(fenceDigest, fence, 2); sqlite3_bind_double(fence, 3, at.timeIntervalSince1970); bind(reason, fence, 4)
            guard sqlite3_step(fence) == SQLITE_DONE else { sqlite3_finalize(fence); throw error(db) }
            sqlite3_finalize(fence)
            try Self.exec(db, "COMMIT;")
        } catch {
            try? Self.exec(db, "ROLLBACK;")
            throw error
        }
    }

    public func registerScanSession(_ session: BinaryIntelligenceScanSession) async throws {
        let db = try requireDB()
        let statement = try prepare(db, "INSERT OR IGNORE INTO bic_scan_sessions(session_id,started_at,trigger) VALUES(?,?,?);")
        defer { sqlite3_finalize(statement) }
        bind(session.identifier, statement, 1); sqlite3_bind_double(statement, 2, session.startedAt.timeIntervalSince1970)
        bind(session.trigger.rawValue, statement, 3)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw error(db) }
    }

    /// Deletes quarantined Build77 TTL records only after their original expiry. They are
    /// never returned by find/findAllCoverage and are never promoted to identityValidated.
    public func purgeQuarantinedLegacyTTL(before date: Date = Date()) async throws -> Int {
        let db = try requireDB(); let statement = try prepare(db, "DELETE FROM bic_evidence_records WHERE freshness_mode='legacyTTL' AND expires_at<=?;")
        defer { sqlite3_finalize(statement) }; sqlite3_bind_double(statement, 1, date.timeIntervalSince1970)
        guard sqlite3_step(statement) == SQLITE_DONE else { throw error(db) }; return Int(sqlite3_changes(db))
    }
    public func recordCount() throws -> Int {
        let db = try requireDB(); let statement = try prepare(db, "SELECT COUNT(*) FROM bic_evidence_records;")
        defer { sqlite3_finalize(statement) }; guard sqlite3_step(statement) == SQLITE_ROW else { throw error(db) }
        return Int(sqlite3_column_int64(statement, 0))
    }
    /// Runs SQLite's structural integrity check. Any result other than exactly "ok" fails closed.
    public func integrityCheck() throws -> String {
        let db = try requireDB()
        let statement = try prepare(db, "PRAGMA quick_check;")
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW, let result = text(statement, 0) else { throw error(db) }
        guard result == "ok" else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.corruptRecord(result) }
        return result
    }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private func requireDB() throws -> OpaquePointer { guard let database else { throw SQLiteBinaryIntelligenceEvidenceRepositoryError.closed }; return database }
    private func prepare(_ db: OpaquePointer, _ sql: String) throws -> OpaquePointer { var stmt: OpaquePointer?; guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let stmt else { throw error(db) }; return stmt }
    private func bind(_ value: String, _ stmt: OpaquePointer, _ index: Int32) { sqlite3_bind_text(stmt, index, value, -1, Self.transient) }
    private func bind(_ value: Data, _ stmt: OpaquePointer, _ index: Int32) { _ = value.withUnsafeBytes { sqlite3_bind_blob(stmt, index, $0.baseAddress, Int32(value.count), Self.transient) } }
    private func blob(_ stmt: OpaquePointer, _ index: Int32) -> Data? { guard let bytes = sqlite3_column_blob(stmt, index) else { return nil }; return Data(bytes: bytes, count: Int(sqlite3_column_bytes(stmt, index))) }
    private func text(_ stmt: OpaquePointer, _ index: Int32) -> String? { guard let value = sqlite3_column_text(stmt, index) else { return nil }; return String(cString: value) }
    private func error(_ db: OpaquePointer) -> SQLiteBinaryIntelligenceEvidenceRepositoryError { .sql(String(cString: sqlite3_errmsg(db))) }
    private static func exec(_ db: OpaquePointer, _ sql: String) throws { var message: UnsafeMutablePointer<CChar>?; guard sqlite3_exec(db, sql, nil, nil, &message) == SQLITE_OK else { let detail = message.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(db)); sqlite3_free(message); throw SQLiteBinaryIntelligenceEvidenceRepositoryError.sql(detail) } }
}
public enum SQLiteBinaryIntelligenceEvidenceRepositoryError: Error {
    case open(String), sql(String), closed, integrityMismatch, corruptRecord(String), staleAnalysisRejected
    case legacyEvidenceWriteRejected
}
