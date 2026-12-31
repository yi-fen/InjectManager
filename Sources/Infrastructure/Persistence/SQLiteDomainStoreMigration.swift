import Foundation
import CSQLite

/// One-time, idempotent extraction of owner tables from the historical shared database.
/// The target schema must be initialized before this helper is called.
public enum SQLiteDomainStoreMigration {
    public static func copyTables(from legacyURL: URL, to targetURL: URL,
                                  domain: String, tables: [String]) throws {
        guard FileManager.default.fileExists(atPath: legacyURL.path),
              legacyURL.standardizedFileURL != targetURL.standardizedFileURL else { return }
        var db: OpaquePointer?
        guard sqlite3_open_v2(targetURL.path, &db,
            SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            if let db { sqlite3_close(db) }
            throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 5_000)
        guard sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS im_domain_migrations(domain TEXT PRIMARY KEY, legacy_path TEXT NOT NULL, migrated_at REAL NOT NULL);", nil, nil, nil) == SQLITE_OK else {
            throw SQLiteDomainStoreMigrationError.schema
        }
        let checkSQL = "SELECT 1 FROM im_domain_migrations WHERE domain=?"
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(db, checkSQL, -1, &check, nil) == SQLITE_OK, let check else { throw SQLiteDomainStoreMigrationError.schema }
        defer { sqlite3_finalize(check) }
        sqlite3_bind_text(check, 1, domain, -1, Self.transient)
        if sqlite3_step(check) == SQLITE_ROW { return }
        let escaped = legacyURL.path.replacingOccurrences(of: "'", with: "''")
        guard sqlite3_exec(db, "ATTACH DATABASE '\(escaped)' AS legacy_store; BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
            throw SQLiteDomainStoreMigrationError.attach
        }
        do {
            for table in tables {
                guard table.range(of: "^[A-Za-z0-9_]+$", options: .regularExpression) != nil else { throw SQLiteDomainStoreMigrationError.schema }
                let sql = "INSERT OR IGNORE INTO main.\(table) SELECT * FROM legacy_store.\(table);"
                let existsSQL = "SELECT 1 FROM legacy_store.sqlite_master WHERE type='table' AND name='\(table)'"
                var exists: OpaquePointer?
                guard sqlite3_prepare_v2(db, existsSQL, -1, &exists, nil) == SQLITE_OK, let exists else { throw SQLiteDomainStoreMigrationError.schema }
                let found = sqlite3_step(exists) == SQLITE_ROW
                sqlite3_finalize(exists)
                guard found else { continue }
                let sourceCount = try rowCount(db, schema: "legacy_store", table: table)
                guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw SQLiteDomainStoreMigrationError.copy(table) }
                let targetCount = try rowCount(db, schema: "main", table: table)
                guard targetCount >= sourceCount else { throw SQLiteDomainStoreMigrationError.copy(table) }
            }
            var insert: OpaquePointer?
            guard sqlite3_prepare_v2(db, "INSERT INTO im_domain_migrations(domain,legacy_path,migrated_at) VALUES(?,?,strftime('%s','now'))", -1, &insert, nil) == SQLITE_OK, let insert else { throw SQLiteDomainStoreMigrationError.schema }
            sqlite3_bind_text(insert, 1, domain, -1, Self.transient)
            sqlite3_bind_text(insert, 2, legacyURL.path, -1, Self.transient)
            let result = sqlite3_step(insert); sqlite3_finalize(insert)
            guard result == SQLITE_DONE, sqlite3_exec(db, "COMMIT; DETACH DATABASE legacy_store;", nil, nil, nil) == SQLITE_OK else { throw SQLiteDomainStoreMigrationError.commit }
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK; DETACH DATABASE legacy_store;", nil, nil, nil)
            throw error
        }
    }



    /// Creates a transactionally consistent SQLite snapshot using the online backup API.
    /// This is used before an older Build84 E8 database is opened in projection-only mode.
    public static func createConsistentSnapshot(from sourceURL: URL, to destinationURL: URL) throws {
        guard FileManager.default.fileExists(atPath: sourceURL.path) else { return }
        try FileManager.default.createDirectory(at: destinationURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var source: OpaquePointer?, destination: OpaquePointer?
        guard sqlite3_open_v2(sourceURL.path, &source, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let source else {
            if let source { sqlite3_close(source) }; throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(source) }
        guard sqlite3_open_v2(destinationURL.path, &destination, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let destination else {
            if let destination { sqlite3_close(destination) }; throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(destination) }
        sqlite3_busy_timeout(source, 5_000); sqlite3_busy_timeout(destination, 5_000)
        guard let backup = sqlite3_backup_init(destination, "main", source, "main") else { throw SQLiteDomainStoreMigrationError.copy("online backup init") }
        var rc = sqlite3_backup_step(backup, -1)
        let deadline = Date().addingTimeInterval(10)
        while (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) && Date() < deadline { sqlite3_sleep(50); rc = sqlite3_backup_step(backup, -1) }
        let finish = sqlite3_backup_finish(backup)
        guard rc == SQLITE_DONE, finish == SQLITE_OK else { throw SQLiteDomainStoreMigrationError.copy("online backup step=\(rc), finish=\(finish)") }
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(destination, "PRAGMA integrity_check;", -1, &check, nil) == SQLITE_OK, let check else { throw SQLiteDomainStoreMigrationError.schema }
        defer { sqlite3_finalize(check) }
        guard sqlite3_step(check) == SQLITE_ROW, let value = sqlite3_column_text(check, 0), String(cString: value) == "ok" else { throw SQLiteDomainStoreMigrationError.copy("snapshot integrity check") }
    }

    /// Returns whether a known table in an existing SQLite file contains at least one row.
    /// Identifiers are restricted to simple SQLite names because callers use static schema names.
    public static func hasRows(at url: URL, table: String) throws -> Bool {
        guard table.range(of: "^[A-Za-z0-9_]+$", options: .regularExpression) != nil,
              FileManager.default.fileExists(atPath: url.path) else { return false }
        var db: OpaquePointer?
        guard sqlite3_open_v2(url.path, &db, SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            if let db { sqlite3_close(db) }
            throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(db) }
        var statement: OpaquePointer?
        let sql = "SELECT 1 FROM \(table) LIMIT 1;"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else {
            return false
        }
        defer { sqlite3_finalize(statement) }
        return sqlite3_step(statement) == SQLITE_ROW
    }

    /// Copies only plugin identity keys referenced by legacy Managed Packages into E6's
    /// private relational index, preserving the FK graph without importing E8's full inventory.
    public static func copyManagedPackagePluginKeys(from legacyURL: URL, to e6URL: URL) throws {
        guard FileManager.default.fileExists(atPath: legacyURL.path),
              legacyURL.standardizedFileURL != e6URL.standardizedFileURL else { return }
        var db: OpaquePointer?
        guard sqlite3_open_v2(e6URL.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            if let db { sqlite3_close(db) }
            throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 5_000)
        try exec(db, "CREATE TABLE IF NOT EXISTS im_domain_migrations(domain TEXT PRIMARY KEY, legacy_path TEXT NOT NULL, migrated_at REAL NOT NULL);")
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT 1 FROM im_domain_migrations WHERE domain=?", -1, &check, nil) == SQLITE_OK, let check else {
            throw SQLiteDomainStoreMigrationError.schema
        }
        sqlite3_bind_text(check, 1, "E6-managed-plugin-keys-v1", -1, transient)
        let done = sqlite3_step(check) == SQLITE_ROW
        sqlite3_finalize(check)
        if done { return }
        let escaped = legacyURL.path.replacingOccurrences(of: "'", with: "''")
        try exec(db, "ATTACH DATABASE '\(escaped)' AS legacy_store; BEGIN IMMEDIATE;")
        do {
            try exec(db, """
                INSERT OR IGNORE INTO main.inventory_plugins
                SELECT * FROM legacy_store.inventory_plugins
                WHERE plugin_id IN (SELECT plugin_id FROM legacy_store.managed_package_plugins);
                """)
            var marker: OpaquePointer?
            guard sqlite3_prepare_v2(db, "INSERT INTO im_domain_migrations(domain,legacy_path,migrated_at) VALUES(?,?,strftime('%s','now'))", -1, &marker, nil) == SQLITE_OK, let marker else {
                throw SQLiteDomainStoreMigrationError.schema
            }
            sqlite3_bind_text(marker, 1, "E6-managed-plugin-keys-v1", -1, transient)
            sqlite3_bind_text(marker, 2, legacyURL.path, -1, transient)
            let result = sqlite3_step(marker); sqlite3_finalize(marker)
            guard result == SQLITE_DONE else { throw SQLiteDomainStoreMigrationError.commit }
            try exec(db, "COMMIT; DETACH DATABASE legacy_store;")
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK; DETACH DATABASE legacy_store;", nil, nil, nil)
            throw error
        }
    }

    /// Extracts only the E6-owned native APP associations from the legacy E8 relation table.
    /// The E6 destination stores these under managed_package_associated_bundles; it does not
    /// import the E8 inventory relation table or take ownership of it.
    public static func copyManagedPackageAssociations(from legacyURL: URL, to e6URL: URL) throws {
        guard FileManager.default.fileExists(atPath: legacyURL.path),
              legacyURL.standardizedFileURL != e6URL.standardizedFileURL else { return }
        var db: OpaquePointer?
        guard sqlite3_open_v2(e6URL.path, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            if let db { sqlite3_close(db) }
            throw SQLiteDomainStoreMigrationError.open
        }
        defer { sqlite3_close(db) }
        sqlite3_busy_timeout(db, 5_000)
        try exec(db, "CREATE TABLE IF NOT EXISTS im_domain_migrations(domain TEXT PRIMARY KEY, legacy_path TEXT NOT NULL, migrated_at REAL NOT NULL);")
        var check: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT 1 FROM im_domain_migrations WHERE domain=?", -1, &check, nil) == SQLITE_OK, let check else {
            throw SQLiteDomainStoreMigrationError.schema
        }
        sqlite3_bind_text(check, 1, "E6-managed-associations-v1", -1, transient)
        let done = sqlite3_step(check) == SQLITE_ROW
        sqlite3_finalize(check)
        if done { return }
        let escaped = legacyURL.path.replacingOccurrences(of: "'", with: "''")
        try exec(db, "ATTACH DATABASE '\(escaped)' AS legacy_store; BEGIN IMMEDIATE;")
        do {
            var exists: OpaquePointer?
            guard sqlite3_prepare_v2(db, "SELECT 1 FROM legacy_store.sqlite_master WHERE type='table' AND name='inventory_plugin_relations'", -1, &exists, nil) == SQLITE_OK, let exists else {
                throw SQLiteDomainStoreMigrationError.schema
            }
            let hasRelations = sqlite3_step(exists) == SQLITE_ROW
            sqlite3_finalize(exists)
            if hasRelations {
                try exec(db, """
                    INSERT OR IGNORE INTO main.managed_package_associated_bundles(managed_package_id,bundle_id)
                    SELECT DISTINCT p.managed_package_id, lower(r.bundle_id)
                    FROM main.managed_package_plugins p
                    JOIN legacy_store.inventory_plugin_relations r ON r.plugin_id=p.plugin_id
                    WHERE r.relation_kind='native';
                    """)
            }
            var marker: OpaquePointer?
            guard sqlite3_prepare_v2(db, "INSERT INTO im_domain_migrations(domain,legacy_path,migrated_at) VALUES(?,?,strftime('%s','now'))", -1, &marker, nil) == SQLITE_OK, let marker else {
                throw SQLiteDomainStoreMigrationError.schema
            }
            sqlite3_bind_text(marker, 1, "E6-managed-associations-v1", -1, transient)
            sqlite3_bind_text(marker, 2, legacyURL.path, -1, transient)
            let result = sqlite3_step(marker); sqlite3_finalize(marker)
            guard result == SQLITE_DONE else { throw SQLiteDomainStoreMigrationError.commit }
            try exec(db, "COMMIT; DETACH DATABASE legacy_store;")
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK; DETACH DATABASE legacy_store;", nil, nil, nil)
            throw error
        }
    }

    private static func exec(_ db: OpaquePointer, _ sql: String) throws {
        guard sqlite3_exec(db, sql, nil, nil, nil) == SQLITE_OK else { throw SQLiteDomainStoreMigrationError.schema }
    }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private static func rowCount(_ db: OpaquePointer, schema: String, table: String) throws -> Int64 {
        var statement: OpaquePointer?
        let sql = "SELECT COUNT(*) FROM \(schema).\(table)"
        guard sqlite3_prepare_v2(db, sql, -1, &statement, nil) == SQLITE_OK, let statement else { throw SQLiteDomainStoreMigrationError.schema }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { throw SQLiteDomainStoreMigrationError.schema }
        return sqlite3_column_int64(statement, 0)
    }
}

public enum SQLiteDomainStoreMigrationError: Error { case open, schema, attach, copy(String), commit }
