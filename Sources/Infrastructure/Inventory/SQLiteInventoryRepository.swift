import Foundation
import CSQLite
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Normalized SQLite inventory persistence. No JSON blobs or serialized record payloads
/// are stored: applications, packages, components, associations, and scan warnings have
/// explicit relational tables and transaction boundaries.
public actor SQLiteInventoryRepository: InventoryRepository, FilterPolicyPersistence {
    private var db: OpaquePointer?
    private let databasePath: String
    private let managedPackageProjectionOnly: Bool

    public init(databaseURL: URL, managedPackageProjectionOnly: Bool = false) throws {
        databasePath = databaseURL.path
        self.managedPackageProjectionOnly = managedPackageProjectionOnly
        try FileManager.default.createDirectory(at: databaseURL.deletingLastPathComponent(), withIntermediateDirectories: true)
        var handle: OpaquePointer?
        guard sqlite3_open_v2(databaseURL.path, &handle, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let handle else {
            throw SQLiteInventoryRepositoryError.open("Unable to open inventory database")
        }
        db = handle
        sqlite3_busy_timeout(handle, 5_000)
        try Self.exec(handle, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")
        try Self.exec(handle, "BEGIN IMMEDIATE;")
        do {
        try Self.exec(handle, """
        CREATE TABLE IF NOT EXISTS inventory_schema_migrations (version INTEGER PRIMARY KEY NOT NULL, applied_at REAL NOT NULL);
        INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(1, strftime('%s','now'));
        -- Build78-R4 canonicalization: E8 must not retain or project BIC technical facts.
        DROP TABLE IF EXISTS inventory_binary_evidence;
        INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(2, strftime('%s','now'));
        CREATE TABLE IF NOT EXISTS inventory_dpkg_packages (
            package_database_root TEXT NOT NULL, package_id TEXT NOT NULL COLLATE NOCASE,
            architecture TEXT NOT NULL COLLATE NOCASE, display_name TEXT NOT NULL, version TEXT,
            status TEXT NOT NULL, desired_action TEXT NOT NULL, error_flag TEXT NOT NULL,
            current_state TEXT NOT NULL, section TEXT, priority TEXT,
            essential INTEGER NOT NULL, maintainer TEXT, author TEXT, description TEXT, homepage TEXT,
            source TEXT, installed_size INTEGER,
            PRIMARY KEY(package_database_root, package_id, architecture)
        );
        CREATE INDEX IF NOT EXISTS idx_inventory_dpkg_package_id ON inventory_dpkg_packages(package_id COLLATE NOCASE);
        CREATE TABLE IF NOT EXISTS inventory_applications (
            bundle_id TEXT PRIMARY KEY COLLATE NOCASE NOT NULL,
            display_name TEXT NOT NULL, version TEXT, build_version TEXT, bundle_path TEXT NOT NULL,
            is_system INTEGER NOT NULL, is_verified INTEGER NOT NULL, updated_at REAL NOT NULL,
            executable_name TEXT, executable_path TEXT, icon_path TEXT, icon_asset_name TEXT
        );
        CREATE TABLE IF NOT EXISTS inventory_plugins (
            plugin_id TEXT PRIMARY KEY NOT NULL, display_name TEXT NOT NULL, package_id TEXT,
            version TEXT, architecture TEXT, package_status TEXT, ownership TEXT NOT NULL,
            package_kind TEXT NOT NULL, is_verified INTEGER NOT NULL, updated_at REAL NOT NULL,
            author TEXT, maintainer TEXT, source_name TEXT, package_database_root TEXT, package_group_id TEXT
        );
        CREATE TABLE IF NOT EXISTS managed_packages (
            managed_package_id TEXT PRIMARY KEY NOT NULL,
            display_name TEXT NOT NULL, version TEXT, architecture TEXT, description TEXT,
            author TEXT, maintainer TEXT, homepage TEXT, icon_path TEXT,
            original_file_name TEXT, original_input_sha256 TEXT, input_format TEXT NOT NULL,
            manifest_id TEXT NOT NULL UNIQUE, receipt_id TEXT NOT NULL UNIQUE,
            state TEXT NOT NULL, installed_at REAL NOT NULL, updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS managed_package_plugins (
            managed_package_id TEXT NOT NULL REFERENCES managed_packages(managed_package_id) ON DELETE CASCADE,
            plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE RESTRICT,
            PRIMARY KEY(managed_package_id, plugin_id), UNIQUE(plugin_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_package_associated_bundles (
            managed_package_id TEXT NOT NULL REFERENCES managed_packages(managed_package_id) ON DELETE CASCADE,
            bundle_id TEXT NOT NULL COLLATE NOCASE,
            PRIMARY KEY(managed_package_id,bundle_id)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_package_components (
            managed_package_id TEXT NOT NULL REFERENCES managed_packages(managed_package_id) ON DELETE CASCADE,
            plugin_id TEXT NOT NULL,
            source_relative_path TEXT NOT NULL, destination_path TEXT NOT NULL,
            component_kind TEXT NOT NULL, sha256 TEXT NOT NULL,
            PRIMARY KEY(managed_package_id, destination_path),
            FOREIGN KEY(managed_package_id, plugin_id) REFERENCES managed_package_plugins(managed_package_id, plugin_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_plugin_identity_descriptors (
            managed_package_id TEXT NOT NULL, plugin_id TEXT NOT NULL,
            display_name TEXT NOT NULL, product_identifier TEXT, debian_package_id TEXT,
            product_version TEXT, architecture TEXT, source_kind TEXT NOT NULL,
            original_file_name TEXT, original_input_sha256 TEXT, debian_version TEXT, debian_architecture TEXT,
            repository_id TEXT, repository_name TEXT, repository_component TEXT,
            package_filename TEXT, download_url TEXT, repository_trust TEXT NOT NULL,
            PRIMARY KEY(managed_package_id, plugin_id),
            FOREIGN KEY(managed_package_id, plugin_id) REFERENCES managed_package_plugins(managed_package_id, plugin_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_plugin_version_evidence (
            managed_package_id TEXT NOT NULL, plugin_id TEXT NOT NULL, evidence_index INTEGER NOT NULL,
            value TEXT NOT NULL, kind TEXT NOT NULL, origin TEXT NOT NULL, confidence TEXT NOT NULL, component_path TEXT,
            PRIMARY KEY(managed_package_id, plugin_id, evidence_index),
            FOREIGN KEY(managed_package_id, plugin_id) REFERENCES managed_plugin_identity_descriptors(managed_package_id, plugin_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_plugin_dylib_evidence (
            managed_package_id TEXT NOT NULL, plugin_id TEXT NOT NULL, evidence_index INTEGER NOT NULL,
            component_path TEXT NOT NULL, sha256 TEXT NOT NULL, architecture TEXT NOT NULL, mach_o_uuid TEXT,
            install_name TEXT, current_version_raw INTEGER, compatibility_version_raw INTEGER, source_version_raw TEXT,
            platform INTEGER, minimum_os INTEGER, analyzer_version TEXT,
            PRIMARY KEY(managed_package_id, plugin_id, evidence_index),
            FOREIGN KEY(managed_package_id, plugin_id) REFERENCES managed_plugin_identity_descriptors(managed_package_id, plugin_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_plugin_plist_evidence (
            managed_package_id TEXT NOT NULL, plugin_id TEXT NOT NULL, evidence_index INTEGER NOT NULL,
            component_path TEXT NOT NULL, sha256 TEXT NOT NULL, provenance TEXT NOT NULL,
            generator_version TEXT, analysis_evidence_id TEXT,
            PRIMARY KEY(managed_package_id, plugin_id, evidence_index),
            FOREIGN KEY(managed_package_id, plugin_id) REFERENCES managed_plugin_identity_descriptors(managed_package_id, plugin_id) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_plugin_plist_targets (
            managed_package_id TEXT NOT NULL, plugin_id TEXT NOT NULL, evidence_index INTEGER NOT NULL,
            target_bundle_id TEXT NOT NULL COLLATE NOCASE,
            PRIMARY KEY(managed_package_id, plugin_id, evidence_index, target_bundle_id),
            FOREIGN KEY(managed_package_id, plugin_id, evidence_index) REFERENCES managed_plugin_plist_evidence(managed_package_id, plugin_id, evidence_index) ON DELETE CASCADE
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS managed_install_receipts (
            receipt_id TEXT PRIMARY KEY NOT NULL, managed_package_id TEXT NOT NULL UNIQUE REFERENCES managed_packages(managed_package_id) ON DELETE CASCADE,
            manifest_id TEXT NOT NULL, transaction_id TEXT NOT NULL UNIQUE,
            verified_artifact_count INTEGER NOT NULL CHECK(verified_artifact_count > 0),
            installed_at REAL NOT NULL, deployment_verified INTEGER NOT NULL CHECK(deployment_verified=1), deployment_receipt BLOB
        );
        CREATE TABLE IF NOT EXISTS managed_install_receipt_artifacts (
            receipt_id TEXT NOT NULL REFERENCES managed_install_receipts(receipt_id) ON DELETE CASCADE,
            destination_path TEXT NOT NULL, sha256 TEXT NOT NULL,
            PRIMARY KEY(receipt_id, destination_path)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_managed_packages_name ON managed_packages(display_name COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_managed_package_components_path ON managed_package_components(destination_path);
        CREATE TABLE IF NOT EXISTS inventory_plugin_components (
            plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE,
            component_path TEXT NOT NULL, component_name TEXT NOT NULL, component_kind TEXT NOT NULL,
            PRIMARY KEY(plugin_id, component_path)
        );
        CREATE TABLE IF NOT EXISTS inventory_plugin_associations (
            plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE,
            bundle_id TEXT NOT NULL COLLATE NOCASE,
            PRIMARY KEY(plugin_id, bundle_id)
        );
        CREATE TABLE IF NOT EXISTS inventory_plugin_relations (
            plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE,
            bundle_id TEXT NOT NULL COLLATE NOCASE, relation_kind TEXT NOT NULL,
            PRIMARY KEY(plugin_id, bundle_id, relation_kind)
        );
        CREATE TABLE IF NOT EXISTS inventory_scans (
            scan_id TEXT PRIMARY KEY NOT NULL, inventory_type TEXT NOT NULL, scanned_at REAL NOT NULL,
            source TEXT NOT NULL, is_authoritative INTEGER NOT NULL, is_complete INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS inventory_scan_batch_commits (
            batch_id TEXT PRIMARY KEY NOT NULL, committed_at REAL NOT NULL,
            applications_authoritative INTEGER NOT NULL, plugins_authoritative INTEGER NOT NULL,
            dpkg_authoritative INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS inventory_scan_warnings (
            scan_id TEXT NOT NULL REFERENCES inventory_scans(scan_id) ON DELETE CASCADE,
            warning_index INTEGER NOT NULL, message TEXT NOT NULL, PRIMARY KEY(scan_id, warning_index)
        );
        CREATE INDEX IF NOT EXISTS idx_inventory_applications_name ON inventory_applications(display_name COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_inventory_plugins_name ON inventory_plugins(display_name COLLATE NOCASE);
        CREATE INDEX IF NOT EXISTS idx_inventory_plugins_package ON inventory_plugins(package_id);
        CREATE INDEX IF NOT EXISTS idx_inventory_associations_bundle ON inventory_plugin_associations(bundle_id);
        CREATE INDEX IF NOT EXISTS idx_inventory_relations_bundle ON inventory_plugin_relations(bundle_id, relation_kind);
        CREATE TABLE IF NOT EXISTS plugin_injection_settings (
            plugin_id TEXT PRIMARY KEY NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE,
            global_enabled INTEGER NOT NULL CHECK(global_enabled IN (0,1)), updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS package_injection_settings (
            package_group_id TEXT PRIMARY KEY NOT NULL,
            global_enabled INTEGER NOT NULL CHECK(global_enabled IN (0,1)), updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS package_setting_migration_conflicts (
            package_group_id TEXT PRIMARY KEY NOT NULL,
            legacy_plugin_count INTEGER NOT NULL,
            minimum_enabled INTEGER NOT NULL,
            maximum_enabled INTEGER NOT NULL,
            detected_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS filter_policy_baselines (
            canonical_path TEXT PRIMARY KEY NOT NULL,
            original_filter_sha256 TEXT NOT NULL,
            original_bundles_json TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS filter_policy_deployments (
            plugin_id TEXT PRIMARY KEY NOT NULL,
            generation TEXT NOT NULL,
            state TEXT NOT NULL CHECK(state IN ('pending','applied')),
            last_error TEXT,
            receipt BLOB,
            updated_at REAL NOT NULL
        );
        CREATE TABLE IF NOT EXISTS application_plugin_settings (
            plugin_id TEXT NOT NULL REFERENCES inventory_plugins(plugin_id) ON DELETE CASCADE,
            bundle_id TEXT NOT NULL COLLATE NOCASE,
            enabled INTEGER NOT NULL CHECK(enabled IN (0,1)), updated_at REAL NOT NULL,
            PRIMARY KEY(plugin_id, bundle_id)
        ) WITHOUT ROWID;
        """)
        // Additive Build37 migration: preserve the complete E6 backup receipt for safe Managed uninstall.
        let receiptColumns = try Self.prepare(handle, "PRAGMA table_info(managed_install_receipts);")
        var hasDeploymentReceipt = false
        while sqlite3_step(receiptColumns) == SQLITE_ROW {
            if Self.text(receiptColumns, 1) == "deployment_receipt" { hasDeploymentReceipt = true }
        }
        sqlite3_finalize(receiptColumns)
        if !hasDeploymentReceipt { try Self.exec(handle, "ALTER TABLE managed_install_receipts ADD COLUMN deployment_receipt BLOB;") }
        try Self.ensureColumn(handle, table: "managed_install_receipts", column: "identity_snapshot_sha256", declaration: "TEXT")
        // Versioned additive migration for databases created by Build 5. No inventory
        // rows are dropped; legacy associations are copied as native evidence.
        try Self.ensureColumn(handle, table: "inventory_applications", column: "executable_name", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_applications", column: "executable_path", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_applications", column: "icon_path", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_applications", column: "icon_asset_name", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_plugins", column: "author", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_plugins", column: "maintainer", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_plugins", column: "source_name", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_plugins", column: "package_database_root", declaration: "TEXT")
        try Self.ensureColumn(handle, table: "inventory_plugins", column: "package_group_id", declaration: "TEXT")
        try Self.exec(handle, "CREATE INDEX IF NOT EXISTS idx_inventory_plugins_package_group ON inventory_plugins(package_group_id);")
        try Self.exec(handle, """
        UPDATE inventory_plugins SET package_group_id = CASE
            WHEN ownership='injectManager' AND EXISTS(SELECT 1 FROM managed_package_plugins WHERE plugin_id=inventory_plugins.plugin_id)
                THEN 'managed:' || lower((SELECT managed_package_id FROM managed_package_plugins WHERE plugin_id=inventory_plugins.plugin_id LIMIT 1))
            WHEN ownership='packageManager' AND package_id IS NOT NULL AND length(package_id)>0
                THEN 'dpkg:' || lower(COALESCE(package_database_root,'')) || ':' || lower(package_id) || ':' || lower(COALESCE(architecture,'all'))
            ELSE 'loose:' || lower(plugin_id)
        END WHERE package_group_id IS NULL OR length(package_group_id)=0;
        """)
        // One-time deterministic migration: consistent legacy member values are kept;
        // conflicting Package members are disabled (fail-closed) and recorded for review.
        let packageSwitchMigration = try Self.prepare(handle, "SELECT 1 FROM inventory_schema_migrations WHERE version=8 LIMIT 1;")
        let packageSwitchMigrationApplied = sqlite3_step(packageSwitchMigration) == SQLITE_ROW
        sqlite3_finalize(packageSwitchMigration)
        if !packageSwitchMigrationApplied {
            try Self.exec(handle, """
            INSERT OR REPLACE INTO package_setting_migration_conflicts(package_group_id,legacy_plugin_count,minimum_enabled,maximum_enabled,detected_at)
                SELECT p.package_group_id,COUNT(*),MIN(s.global_enabled),MAX(s.global_enabled),strftime('%s','now')
                FROM inventory_plugins p JOIN plugin_injection_settings s ON s.plugin_id=p.plugin_id
                WHERE p.package_group_id IS NOT NULL GROUP BY p.package_group_id
                HAVING MIN(s.global_enabled) <> MAX(s.global_enabled);
            DELETE FROM package_injection_settings WHERE package_group_id IN (
                SELECT p.package_group_id FROM inventory_plugins p JOIN plugin_injection_settings s ON s.plugin_id=p.plugin_id
                WHERE p.package_group_id IS NOT NULL GROUP BY p.package_group_id
            );
            INSERT INTO package_injection_settings(package_group_id,global_enabled,updated_at)
                SELECT p.package_group_id,CASE WHEN MIN(s.global_enabled)=MAX(s.global_enabled) THEN MIN(s.global_enabled) ELSE 0 END,MAX(s.updated_at)
                FROM inventory_plugins p JOIN plugin_injection_settings s ON s.plugin_id=p.plugin_id
                WHERE p.package_group_id IS NOT NULL GROUP BY p.package_group_id;
            INSERT INTO inventory_schema_migrations(version,applied_at) VALUES(8,strftime('%s','now'));
            """)
        }
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) SELECT plugin_id,bundle_id,'native' FROM inventory_plugin_associations;")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(2, strftime('%s','now'));")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(3, strftime('%s','now'));")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(4, strftime('%s','now'));")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(5, strftime('%s','now'));")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(6, strftime('%s','now'));")
        try Self.exec(handle, "INSERT OR IGNORE INTO inventory_schema_migrations(version, applied_at) VALUES(7, strftime('%s','now'));")
        if managedPackageProjectionOnly {
            // E8 stores only the derived inventory projection. E6 owns Manifest, component
            // hashes, plugin identity evidence, Receipt payloads and Receipt artifacts.
            try Self.exec(handle, """
                DELETE FROM managed_install_receipt_artifacts;
                DELETE FROM managed_install_receipts;
                DELETE FROM managed_package_components;
                DELETE FROM managed_package_associated_bundles;
                DELETE FROM managed_plugin_plist_targets;
                DELETE FROM managed_plugin_plist_evidence;
                DELETE FROM managed_plugin_dylib_evidence;
                DELETE FROM managed_plugin_version_evidence;
                DELETE FROM managed_plugin_identity_descriptors;
                DROP TABLE IF EXISTS managed_plugin_plist_targets;
                DROP TABLE IF EXISTS managed_plugin_plist_evidence;
                DROP TABLE IF EXISTS managed_plugin_dylib_evidence;
                DROP TABLE IF EXISTS managed_plugin_version_evidence;
                DROP TABLE IF EXISTS managed_plugin_identity_descriptors;
                DROP TABLE IF EXISTS managed_package_components;
                DROP TABLE IF EXISTS managed_package_associated_bundles;
                DROP TABLE IF EXISTS managed_install_receipt_artifacts;
                DROP TABLE IF EXISTS managed_install_receipts;
                """)
        }
        try Self.exec(handle, "COMMIT;")
        _ = chmod(databaseURL.path, mode_t(S_IRUSR | S_IWUSR))
        } catch {
            try? Self.exec(handle, "ROLLBACK;")
            _ = sqlite3_close(handle)
            db = nil
            throw error
        }
    }
    deinit { if let db { sqlite3_close(db) } }

    public func integrityReport() throws -> SQLiteInventoryIntegrityReport {
        let db = try requireDB()
        let integrity = try Self.collectTextColumn(db, sql: "PRAGMA integrity_check;")
        let foreignKeys = try Self.collectTextColumn(db, sql: "PRAGMA foreign_key_check;", column: 0)
        return SQLiteInventoryIntegrityReport(integrityMessages: integrity, foreignKeyViolations: foreignKeys)
    }

    /// WAL-safe SQLite online backup; validates the snapshot before atomic publication.
    public func createConsistentBackup(at destinationURL: URL) throws {
        let source = try requireDB(), destination = destinationURL.standardizedFileURL
        try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
        let temporary = destination.deletingLastPathComponent().appendingPathComponent(".\(destination.lastPathComponent).\(UUID().uuidString).backup.tmp")
        var backupDB: OpaquePointer?
        let openRC = sqlite3_open_v2(temporary.path, &backupDB, SQLITE_OPEN_CREATE | SQLITE_OPEN_READWRITE | SQLITE_OPEN_EXCLUSIVE | SQLITE_OPEN_FULLMUTEX, nil)
        guard openRC == SQLITE_OK, let backupDB else { if let backupDB { sqlite3_close(backupDB) }; throw SQLiteInventoryRepositoryError.open("Unable to create SQLite backup snapshot") }
        var removeTemporary = true
        defer { if removeTemporary { try? FileManager.default.removeItem(at: temporary); try? FileManager.default.removeItem(atPath: temporary.path + "-journal") } }
        sqlite3_busy_timeout(backupDB, 5_000)
        do {
            guard let backup = sqlite3_backup_init(backupDB, "main", source, "main") else { throw SQLiteInventoryRepositoryError.sql(String(cString: sqlite3_errmsg(backupDB))) }
            let maximumBusyWaitNanoseconds: UInt64 = 15_000_000_000
            var busyWaitNanoseconds: UInt64 = 0
            var stepRC = SQLITE_OK
            repeat {
                if Task.isCancelled {
                    _ = sqlite3_backup_finish(backup)
                    throw CancellationError()
                }
                stepRC = sqlite3_backup_step(backup, 256)
                if stepRC == SQLITE_DONE { break }
                if stepRC == SQLITE_BUSY || stepRC == SQLITE_LOCKED {
                    guard busyWaitNanoseconds < maximumBusyWaitNanoseconds else {
                        _ = sqlite3_backup_finish(backup)
                        throw SQLiteInventoryRepositoryError.sql("SQLite online backup exceeded the 15-second cumulative lock-wait budget")
                    }
                    sqlite3_sleep(10)
                    busyWaitNanoseconds += 10_000_000
                }
            } while stepRC == SQLITE_OK || stepRC == SQLITE_BUSY || stepRC == SQLITE_LOCKED
            let finishRC = sqlite3_backup_finish(backup)
            guard stepRC == SQLITE_DONE, finishRC == SQLITE_OK else { throw SQLiteInventoryRepositoryError.sql("SQLite online backup failed (step=\(stepRC), finish=\(finishRC))") }
            let integrity = try Self.collectTextColumn(backupDB, sql: "PRAGMA integrity_check;")
            let foreignKeys = try Self.collectTextColumn(backupDB, sql: "PRAGMA foreign_key_check;", column: 0)
            guard integrity == ["ok"], foreignKeys.isEmpty else { throw SQLiteInventoryRepositoryError.sql("SQLite backup validation failed: \(integrity) / \(foreignKeys)") }
        } catch { _ = sqlite3_close(backupDB); throw error }
        guard sqlite3_close(backupDB) == SQLITE_OK else { throw SQLiteInventoryRepositoryError.sql("Unable to close SQLite backup snapshot") }
        try DurablePOSIXFile.publishExistingFileAtomically(temporary, to: destination)
        removeTemporary = false
    }

    /// Publishes all authoritative inventory domains as one filesystem-atomic database image.
    /// Mutations are applied to an isolated SQLite online-backup clone; the live database path
    /// is replaced only after every domain and Managed reconciliation has committed successfully.
    public func commitInventoryScanBatch(_ batch: InventoryScanBatchCommit) async throws -> ManagedPackageReconciliationReport {
        let liveDB = try requireDB()
        let directory = URL(fileURLWithPath: databasePath).deletingLastPathComponent()
        let stagingURL = directory.appendingPathComponent(".inventory-scan-\(UUID().uuidString).sqlite3")
        try createConsistentBackup(at: stagingURL)
        try Task.checkCancellation()
        var stagingDB: OpaquePointer?
        var published = false
        do {
            let openRC = sqlite3_open_v2(stagingURL.path, &stagingDB, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
            guard openRC == SQLITE_OK, let stagedHandle = stagingDB else { throw SQLiteInventoryRepositoryError.open("Unable to open staged inventory database") }
            sqlite3_busy_timeout(stagedHandle, 5_000)
            try Self.exec(stagedHandle, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;")
            // These helpers are synchronous and operate on the staged handle. No await occurs
            // while the live actor is publishing, so actor reentrancy cannot interleave writes.
            try Task.checkCancellation()
            if batch.applicationMetadata.isAuthoritative {
                try replaceApplications(in: stagedHandle, records: batch.applications, metadata: batch.applicationMetadata)
            }
            try Task.checkCancellation()
            // Commit DPKG identity before plugin reconciliation so same-scan external
            // uninstall/config-file evidence is visible to missing-code pruning.
            if batch.dpkgMetadata.isAuthoritative {
                try replaceDPKGPackages(in: stagedHandle, records: batch.dpkgPackages, metadata: batch.dpkgMetadata)
            }
            try Task.checkCancellation()
            if batch.pluginMetadata.isAuthoritative {
                try replacePlugins(
                    in: stagedHandle,
                    records: batch.plugins,
                    metadata: batch.pluginMetadata,
                    packageRemovalEvidenceAuthoritative: batch.dpkgMetadata.isAuthoritative
                )
            }
            try Task.checkCancellation()
            let reconciliation = managedPackageProjectionOnly
                ? ManagedPackageReconciliationReport(checkedPackageCount: 0, installedCount: 0, modifiedCount: 0,
                    partiallyMissingCount: 0, needsReconciliationCount: 0, warnings: [])
                : try reconcileManagedPackages(in: stagedHandle)
            try Task.checkCancellation()
            try recordScanBatchCommit(in: stagedHandle, batch: batch)
            try Self.exec(stagedHandle, "PRAGMA wal_checkpoint(TRUNCATE);")
            guard sqlite3_close(stagedHandle) == SQLITE_OK else { throw SQLiteInventoryRepositoryError.sql("Unable to close staged inventory database") }
            stagingDB = nil
            try? FileManager.default.removeItem(atPath: stagingURL.path + "-wal")
            try? FileManager.default.removeItem(atPath: stagingURL.path + "-shm")

            // The live image remains untouched until all three domains and reconciliation
            // are durable in the staged file. Same-directory rename is the publication point.
            try Task.checkCancellation()
            try Self.exec(liveDB, "PRAGMA wal_checkpoint(TRUNCATE);")
            guard sqlite3_close(liveDB) == SQLITE_OK else { throw SQLiteInventoryRepositoryError.sql("Unable to close live inventory database for atomic scan publication") }
            db = nil
            try? FileManager.default.removeItem(atPath: databasePath + "-wal")
            try? FileManager.default.removeItem(atPath: databasePath + "-shm")
            do {
                try DurablePOSIXFile.publishExistingFileAtomically(stagingURL, to: URL(fileURLWithPath: databasePath))
                published = true
                try reopenAfterScanBatchPublication()
            } catch {
                if db == nil { try? reopenAfterScanBatchPublication() }
                throw error
            }
            return reconciliation
        } catch {
            if let stagingDB { _ = sqlite3_close(stagingDB) }
            if db == nil { try? reopenAfterScanBatchPublication() }
            if !published {
                try? FileManager.default.removeItem(at: stagingURL)
                try? FileManager.default.removeItem(atPath: stagingURL.path + "-wal")
                try? FileManager.default.removeItem(atPath: stagingURL.path + "-shm")
            }
            throw error
        }
    }

    private func recordScanBatchCommit(in db: OpaquePointer, batch: InventoryScanBatchCommit) throws {
        try Self.begin(db)
        do {
            let statement = try Self.prepare(db, "INSERT INTO inventory_scan_batch_commits(batch_id,committed_at,applications_authoritative,plugins_authoritative,dpkg_authoritative) VALUES(?,?,?,?,?);")
            defer { sqlite3_finalize(statement) }
            Self.bind(batch.scanIdentifier, statement, 1); sqlite3_bind_double(statement, 2, Date().timeIntervalSince1970)
            sqlite3_bind_int(statement, 3, batch.applicationMetadata.isAuthoritative ? 1 : 0)
            sqlite3_bind_int(statement, 4, batch.pluginMetadata.isAuthoritative ? 1 : 0)
            sqlite3_bind_int(statement, 5, batch.dpkgMetadata.isAuthoritative ? 1 : 0)
            try Self.step(db, statement); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    private func reopenAfterScanBatchPublication() throws {
        var handle: OpaquePointer?
        let rc = sqlite3_open_v2(databasePath, &handle, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil)
        guard rc == SQLITE_OK, let handle else {
            if let handle { sqlite3_close(handle) }
            throw SQLiteInventoryRepositoryError.open("Unable to reopen inventory database after scan-batch publication")
        }
        sqlite3_busy_timeout(handle, 5_000)
        do { try Self.exec(handle, "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL;"); db = handle }
        catch { sqlite3_close(handle); throw error }
    }

    public func replaceDPKGPackages(_ records: [InventoryDPKGPackage], metadata: InventoryScanMetadata) async throws {
        let db = try requireDB()
        try replaceDPKGPackages(in: db, records: records, metadata: metadata)
    }

    private func replaceDPKGPackages(in db: OpaquePointer, records: [InventoryDPKGPackage], metadata: InventoryScanMetadata) throws {
        try Self.begin(db)
        do {
            if metadata.isComplete { try Self.exec(db, "DELETE FROM inventory_dpkg_packages;") }
            let sql = "INSERT INTO inventory_dpkg_packages(package_database_root,package_id,architecture,display_name,version,status,desired_action,error_flag,current_state,section,priority,essential,maintainer,author,description,homepage,source,installed_size) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(package_database_root,package_id,architecture) DO UPDATE SET display_name=excluded.display_name,version=excluded.version,status=excluded.status,desired_action=excluded.desired_action,error_flag=excluded.error_flag,current_state=excluded.current_state,section=excluded.section,priority=excluded.priority,essential=excluded.essential,maintainer=excluded.maintainer,author=excluded.author,description=excluded.description,homepage=excluded.homepage,source=excluded.source,installed_size=excluded.installed_size;"
            for package in records {
                let row = try Self.prepare(db, sql); defer { sqlite3_finalize(row) }
                Self.bind(package.packageDatabaseRoot, row, 1); Self.bind(package.packageIdentifier, row, 2); Self.bind(package.architecture, row, 3)
                Self.bind(package.displayName, row, 4); Self.bind(package.version, row, 5); Self.bind(package.status, row, 6)
                Self.bind(package.desiredAction.rawValue, row, 7); Self.bind(package.errorFlag.rawValue, row, 8)
                Self.bind(package.currentState.rawValue, row, 9); Self.bind(package.section, row, 10); Self.bind(package.priority, row, 11)
                sqlite3_bind_int(row, 12, package.essential ? 1 : 0); Self.bind(package.maintainer, row, 13); Self.bind(package.author, row, 14)
                Self.bind(package.description, row, 15); Self.bind(package.homepage, row, 16); Self.bind(package.source, row, 17)
                if let size = package.installedSize { sqlite3_bind_int64(row, 18, size) } else { sqlite3_bind_null(row, 18) }
                try Self.step(db, row)
            }
            try recordScan(db, metadata: metadata, kind: "dpkgPackages"); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
        }

    public func dpkgPackages() async throws -> [InventoryDPKGPackage] {
        let db = try requireDB()
        let sql = "SELECT package_database_root,package_id,architecture,display_name,version,status,desired_action,error_flag,current_state,section,priority,essential,maintainer,author,description,homepage,source,installed_size FROM inventory_dpkg_packages ORDER BY display_name COLLATE NOCASE,package_id COLLATE NOCASE;"
        let row = try Self.prepare(db, sql); defer { sqlite3_finalize(row) }
        var result: [InventoryDPKGPackage] = []
        while true {
            let rc = sqlite3_step(row); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            let desired = DPKGPackageDesiredAction(rawValue: Self.text(row, 6) ?? "unknown") ?? .unknown
            let errorFlag = DPKGPackageErrorFlag(rawValue: Self.text(row, 7) ?? "unknown") ?? .unknown
            let state = DPKGPackageCurrentState(rawValue: Self.text(row, 8) ?? "unknown") ?? .unknown
            result.append(InventoryDPKGPackage(packageIdentifier: Self.text(row, 1) ?? "", displayName: Self.text(row, 3) ?? "",
                version: Self.text(row, 4), architecture: Self.text(row, 2) ?? "all", status: Self.text(row, 5) ?? "",
                currentState: state, desiredAction: desired, errorFlag: errorFlag,
                section: Self.text(row, 9), priority: Self.text(row, 10), essential: sqlite3_column_int(row, 11) != 0,
                maintainer: Self.text(row, 12), author: Self.text(row, 13), description: Self.text(row, 14), homepage: Self.text(row, 15),
                source: Self.text(row, 16), installedSize: sqlite3_column_type(row, 17) == SQLITE_NULL ? nil : sqlite3_column_int64(row, 17),
                packageDatabaseRoot: Self.text(row, 0) ?? ""))
        }
        return result
    }

    public func inventorySnapshotCompleteness() async throws -> InventorySnapshotCompleteness? {
        let db = try requireDB()
        let latest = try Self.prepare(db, "SELECT batch_id FROM inventory_scan_batch_commits ORDER BY committed_at DESC,batch_id DESC LIMIT 1;")
        defer { sqlite3_finalize(latest) }
        guard sqlite3_step(latest) == SQLITE_ROW, let batchID = Self.text(latest, 0) else { return nil }
        let query = try Self.prepare(db, "SELECT COUNT(*),MIN(is_authoritative),MIN(is_complete) FROM inventory_scans WHERE scan_id IN (?,?,?);")
        defer { sqlite3_finalize(query) }
        Self.bind(batchID + ":applications", query, 1)
        Self.bind(batchID + ":plugins", query, 2)
        Self.bind(batchID + ":dpkgPackages", query, 3)
        guard sqlite3_step(query) == SQLITE_ROW, sqlite3_column_int(query, 0) == 3 else { return nil }
        return InventorySnapshotCompleteness(isAuthoritative: sqlite3_column_int(query, 1) != 0,
            isComplete: sqlite3_column_int(query, 2) != 0)
    }

    public func dpkgPackageScanMetadata() async throws -> InventoryScanMetadata? {
        let db = try requireDB()
        let row = try Self.prepare(db, "SELECT scan_id,scanned_at,source,is_authoritative,is_complete FROM inventory_scans WHERE inventory_type='dpkgPackages' ORDER BY scanned_at DESC LIMIT 1;")
        defer { sqlite3_finalize(row) }
        guard sqlite3_step(row) == SQLITE_ROW else { return nil }
        let scanID = Self.text(row, 0) ?? ""
        let warningsQuery = try Self.prepare(db, "SELECT message FROM inventory_scan_warnings WHERE scan_id=? ORDER BY warning_index;")
        defer { sqlite3_finalize(warningsQuery) }; Self.bind(scanID, warningsQuery, 1)
        var warnings: [String] = []; while sqlite3_step(warningsQuery) == SQLITE_ROW { if let message = Self.text(warningsQuery, 0) { warnings.append(message) } }
        return InventoryScanMetadata(scanID: scanID, scannedAt: Date(timeIntervalSince1970: sqlite3_column_double(row, 1)),
            source: Self.text(row, 2) ?? "dpkg-status-all-packages", warnings: warnings,
            isAuthoritative: sqlite3_column_int(row, 3) != 0, isComplete: sqlite3_column_int(row, 4) != 0)
    }

        public func replaceApplications(_ records: [InventoryApplication], metadata: InventoryScanMetadata) async throws {
        let db = try requireDB()
        try replaceApplications(in: db, records: records, metadata: metadata)
    }

    private func replaceApplications(in db: OpaquePointer, records: [InventoryApplication], metadata: InventoryScanMetadata) throws {
        try Self.begin(db)
        do {
            if metadata.isComplete { try Self.exec(db, "DELETE FROM inventory_applications;") }
            let sql = "INSERT INTO inventory_applications(bundle_id,display_name,version,build_version,bundle_path,is_system,is_verified,updated_at,executable_name,executable_path,icon_path,icon_asset_name) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(bundle_id) DO UPDATE SET display_name=excluded.display_name,version=excluded.version,build_version=excluded.build_version,bundle_path=excluded.bundle_path,is_system=excluded.is_system,is_verified=excluded.is_verified,updated_at=excluded.updated_at,executable_name=excluded.executable_name,executable_path=excluded.executable_path,icon_path=excluded.icon_path,icon_asset_name=excluded.icon_asset_name;"
            for app in records {
                let s = try Self.prepare(db, sql); defer { sqlite3_finalize(s) }
                Self.bind(app.bundleIdentifier, s, 1); Self.bind(app.displayName, s, 2); Self.bind(app.version, s, 3)
                Self.bind(app.buildVersion, s, 4); Self.bind(app.bundlePath, s, 5)
                sqlite3_bind_int(s, 6, app.isSystemApplication ? 1 : 0); sqlite3_bind_int(s, 7, app.isVerified ? 1 : 0)
                sqlite3_bind_double(s, 8, metadata.scannedAt.timeIntervalSince1970); Self.bind(app.executableName, s, 9); Self.bind(app.executablePath, s, 10)
                Self.bind(app.iconPath, s, 11); Self.bind(app.iconAssetName, s, 12); try Self.step(db, s)
            }
            try recordScan(db, metadata: metadata, kind: "applications"); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
        }

        public func replacePlugins(_ records: [InventoryPlugin], metadata: InventoryScanMetadata) async throws {
        let db = try requireDB()
        try replacePlugins(in: db, records: records, metadata: metadata, packageRemovalEvidenceAuthoritative: true)
    }

    private func replacePlugins(
        in db: OpaquePointer,
        records: [InventoryPlugin],
        metadata: InventoryScanMetadata,
        packageRemovalEvidenceAuthoritative: Bool
    ) throws {
        try Self.begin(db)
        do {
            let sql = "INSERT INTO inventory_plugins(plugin_id,display_name,package_id,version,architecture,package_status,ownership,package_kind,is_verified,updated_at,author,maintainer,source_name,package_database_root,package_group_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(plugin_id) DO UPDATE SET display_name=excluded.display_name,package_id=excluded.package_id,version=excluded.version,architecture=excluded.architecture,package_status=excluded.package_status,ownership=excluded.ownership,package_kind=excluded.package_kind,is_verified=excluded.is_verified,updated_at=excluded.updated_at,author=excluded.author,maintainer=excluded.maintainer,source_name=excluded.source_name,package_database_root=excluded.package_database_root,package_group_id=excluded.package_group_id;"
            for plugin in records {
                let s = try Self.prepare(db, sql); defer { sqlite3_finalize(s) }
                Self.bind(plugin.identifier, s, 1); Self.bind(plugin.displayName, s, 2); Self.bind(plugin.packageIdentifier, s, 3)
                Self.bind(plugin.version, s, 4); Self.bind(plugin.architecture, s, 5); Self.bind(plugin.packageStatus, s, 6)
                Self.bind(plugin.ownership.rawValue, s, 7); Self.bind(plugin.packageKind.rawValue, s, 8)
                sqlite3_bind_int(s, 9, plugin.isVerified ? 1 : 0); sqlite3_bind_double(s, 10, metadata.scannedAt.timeIntervalSince1970)
                Self.bind(plugin.author, s, 11); Self.bind(plugin.maintainer, s, 12); Self.bind(plugin.sourceName, s, 13); Self.bind(plugin.packageDatabaseRoot, s, 14); Self.bind(plugin.packageGroupIdentifier, s, 15)
                try Self.step(db, s)
                let deleteChildren = try Self.prepare(db, "DELETE FROM inventory_plugin_components WHERE plugin_id=?;"); defer { sqlite3_finalize(deleteChildren) }
                Self.bind(plugin.identifier, deleteChildren, 1); try Self.step(db, deleteChildren)
                let deleteRelations = try Self.prepare(db, "DELETE FROM inventory_plugin_relations WHERE plugin_id=? AND relation_kind='native';"); defer { sqlite3_finalize(deleteRelations) }
                Self.bind(plugin.identifier, deleteRelations, 1); try Self.step(db, deleteRelations)
                for component in plugin.components {
                    let c = try Self.prepare(db, "INSERT INTO inventory_plugin_components(plugin_id,component_path,component_name,component_kind) VALUES(?,?,?,?);"); defer { sqlite3_finalize(c) }
                    Self.bind(plugin.identifier, c, 1); Self.bind(component.path, c, 2); Self.bind(component.name, c, 3); Self.bind(component.kind, c, 4)
                    try Self.step(db, c)
                }
                for bundleID in plugin.associatedBundleIdentifiers {
                    let a = try Self.prepare(db, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'native');")
                    defer { sqlite3_finalize(a) }
                    Self.bind(plugin.identifier, a, 1); Self.bind(bundleID, a, 2); try Self.step(db, a)
                }
                // Restore native associations only from the independent E8 baseline,
                // never from self-asserted Filter.plist marker fields. This keeps APP
                // inventory stable when the active static allowlist is intentionally empty.
                for component in plugin.components where component.kind.localizedCaseInsensitiveContains("filter") {
                    let baselineQuery = try Self.prepare(db, "SELECT original_bundles_json FROM filter_policy_baselines WHERE canonical_path=?;")
                    defer { sqlite3_finalize(baselineQuery) }
                    Self.bind(URL(fileURLWithPath: component.path).standardizedFileURL.path, baselineQuery, 1)
                    if sqlite3_step(baselineQuery) == SQLITE_ROW, let json = Self.text(baselineQuery, 0),
                       let baselineBundles = try? JSONDecoder().decode([String].self, from: Data(json.utf8)) {
                        for bundleID in baselineBundles {
                            let relation = try Self.prepare(db, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'native');")
                            defer { sqlite3_finalize(relation) }
                            Self.bind(plugin.identifier, relation, 1); Self.bind(bundleID, relation, 2); try Self.step(db, relation)
                        }
                    }
                }
                // Accept explicit user-managed relations on first import, but never delete
                // persisted extension rows during a discovery refresh.
                for bundleID in plugin.extendedAssociatedBundleIdentifiers {
                    let a = try Self.prepare(db, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'extended');")
                    defer { sqlite3_finalize(a) }
                    Self.bind(plugin.identifier, a, 1); Self.bind(bundleID, a, 2); try Self.step(db, a)
                }
            }
            try mergeSupersededUnknownPlugins(db, records: records)
            // Global stale deletion is gated on a complete scan. Exact ENOENT evidence plus
            // an Unknown identity or authoritative DPKG removal is strong enough to prune a
            // code-component row even when unrelated scan warnings make the broader scan incomplete.
            try deleteConfirmedMissingUninstalledCodePlugins(
                db,
                packageRemovalEvidenceAuthoritative: packageRemovalEvidenceAuthoritative
            )
            if metadata.isComplete {
                try deleteStalePlugins(db, currentIdentifiers: Set(records.map { $0.identifier }))
            }
            try recordScan(db, metadata: metadata, kind: "plugins"); try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
        }

    /// Commits package identity only when a verified E6 receipt matches every manifest artifact.
    /// Scanners never call this API; discovery cannot create Managed ownership.
    public func registerManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                       receipt: ManagedInstallReceipt) async throws {
        try await registerInstalledManagedPackage(record, manifest: manifest, receipt: receipt)
    }

    public func registerInstalledManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                       receipt: ManagedInstallReceipt) async throws {
        guard record.managedPackageIdentifier == manifest.managedPackageIdentifier,
              record.manifestIdentifier == manifest.manifestIdentifier,
              record.receiptIdentifier == receipt.receiptIdentifier,
              record.pluginIdentifiers == manifest.pluginIdentifiers,
              record.managedPackageIdentifier.hasPrefix("im.managed."),
              record.state == .installed,
              !record.pluginIdentifiers.isEmpty, !manifest.components.isEmpty,
              Set(record.pluginIdentifiers).count == record.pluginIdentifiers.count,
              manifest.associatedBundleIdentifiers.allSatisfy({ $0.contains(".") && !$0.contains("/") }),
              manifest.components.allSatisfy({ record.pluginIdentifiers.contains($0.pluginIdentifier) }),
              Set(manifest.components.map(\.destinationPath)).count == manifest.components.count,
              record.inputFormat == manifest.inputFormat,
              record.originalFileName == manifest.originalFileName,
              record.originalInputSHA256 == manifest.originalInputSHA256,
              record.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              (manifest.pluginIdentityDescriptors.isEmpty || Set(manifest.pluginIdentityDescriptors.map(\.pluginIdentifier)) == Set(manifest.pluginIdentifiers)),
              manifest.pluginIdentityDescriptors.allSatisfy({ $0.source.kind != .repositoryDownload ||
                  ($0.source.repositoryTrust == .authenticated && $0.debianPackageIdentifier?.isEmpty == false && $0.source.debianVersion?.isEmpty == false) }),
              manifest.components.allSatisfy({ component in
                  let sourceParts = component.sourceRelativePath.split(separator: "/", omittingEmptySubsequences: false)
                  let destinationParts = component.destinationPath.split(separator: "/", omittingEmptySubsequences: false)
                  return !component.sourceRelativePath.hasPrefix("/") && !sourceParts.contains("..") && !component.sourceRelativePath.contains("\\") &&
                      component.destinationPath.hasPrefix("/") && !destinationParts.contains("..") &&
                      component.sha256.count == 64 && component.sha256.allSatisfy(\.isHexDigit)
              }) else {
            throw ManagedPackageRegistrationError.invalidIdentity
        }
        guard receipt.isDeploymentVerified, !receipt.transactionIdentifier.isEmpty,
              receipt.manifestIdentifier == manifest.manifestIdentifier,
              let deploymentReceipt = receipt.deploymentReceipt,
              deploymentReceipt.transactionID == receipt.transactionIdentifier else { throw ManagedPackageRegistrationError.unverifiedReceipt }
        let expected = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath, $0.sha256.lowercased()) })
        let deployed = Dictionary(uniqueKeysWithValues: deploymentReceipt.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        guard expected.count == manifest.components.count,
              deploymentReceipt.completedOperationCount == expected.count,
              deploymentReceipt.artifacts.count == expected.count, deployed == expected,
              expected == receipt.verifiedArtifactSHA256,
              expected.values.allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }) else {
            throw ManagedPackageRegistrationError.artifactMismatch
        }
        let identityDigest = ManagedPluginIdentityDigest.sha256(manifest.pluginIdentityDescriptors)
        guard receipt.identitySnapshotSHA256 == identityDigest else { throw ManagedPackageRegistrationError.invalidIdentity }
        let db = try requireDB(); try Self.begin(db)
        do {
            for pluginID in record.pluginIdentifiers {
                let identity = record.pluginIdentityDescriptors.first { $0.pluginIdentifier.caseInsensitiveCompare(pluginID) == .orderedSame }
                let debianPackageID = identity?.debianPackageIdentifier ?? identity?.source.debianPackageIdentifier
                let debianVersion = identity?.source.debianVersion ?? identity?.versionEvidence.first(where: { $0.kind == .debianPackageVersion })?.value
                let debianArchitecture = identity?.source.debianArchitecture
                let pluginVersion = debianVersion ?? record.version
                let pluginArchitecture = debianArchitecture ?? (debianPackageID == nil ? record.architecture : nil)
                let check = try Self.prepare(db, "SELECT ownership,package_kind,package_id FROM inventory_plugins WHERE plugin_id=? LIMIT 1;")
                Self.bind(pluginID, check, 1)
                let found = sqlite3_step(check) == SQLITE_ROW
                let existingOwnership = found ? (Self.text(check, 0) ?? "unknown") : nil
                let existingKind = found ? (Self.text(check, 1) ?? "unknown") : nil
                let existingDebPackage = found ? Self.text(check, 2) : nil
                sqlite3_finalize(check)
                if found {
                    // A previously scanned loose/unknown component may become Managed only after
                    // this verified E6 receipt. DPKG and already-owned Managed records are immutable here.
                    let isPreviouslyManagedProjection = existingOwnership == InventoryOwnership.injectManager.rawValue &&
                        existingKind == InventoryPackageKind.managedPackage.rawValue && existingDebPackage == debianPackageID
                    let isUnclaimedInventoryCandidate = existingOwnership == InventoryOwnership.unknown.rawValue &&
                        existingDebPackage == nil && (existingKind == InventoryPackageKind.unknown.rawValue ||
                            existingKind == InventoryPackageKind.looseComponent.rawValue)
                    guard isPreviouslyManagedProjection || isUnclaimedInventoryCandidate else {
                        throw ManagedPackageRegistrationError.invalidIdentity
                    }
                    let update = try Self.prepare(db, "UPDATE inventory_plugins SET display_name=?,package_id=?,version=?,architecture=?,ownership='injectManager',package_kind='managedPackage',is_verified=1,updated_at=? WHERE plugin_id=?;")
                    defer { sqlite3_finalize(update) }
                    Self.bind(record.displayName, update, 1); Self.bind(debianPackageID, update, 2)
                    Self.bind(pluginVersion, update, 3); Self.bind(pluginArchitecture, update, 4)
                    sqlite3_bind_double(update, 5, record.installedAt.timeIntervalSince1970)
                    Self.bind(pluginID, update, 6); try Self.step(db, update)
                    let clear = try Self.prepare(db, "DELETE FROM inventory_plugin_components WHERE plugin_id=?;")
                    defer { sqlite3_finalize(clear) }; Self.bind(pluginID, clear, 1); try Self.step(db, clear)
                } else {
                    let plugin = try Self.prepare(db, "INSERT INTO inventory_plugins(plugin_id,display_name,package_id,version,architecture,package_status,ownership,package_kind,is_verified,updated_at,author,maintainer,source_name,package_database_root) VALUES(?,?,?,?,?,?,?,'managedPackage',1,?,NULL,NULL,NULL,NULL);")
                    defer { sqlite3_finalize(plugin) }
                    Self.bind(pluginID, plugin, 1); Self.bind(record.displayName, plugin, 2)
                    Self.bind(debianPackageID, plugin, 3); Self.bind(pluginVersion, plugin, 4); Self.bind(pluginArchitecture, plugin, 5)
                    Self.bind("installed", plugin, 6); Self.bind(InventoryOwnership.injectManager.rawValue, plugin, 7)
                    sqlite3_bind_double(plugin, 8, record.installedAt.timeIntervalSince1970); try Self.step(db, plugin)
                }
                for component in manifest.components where component.pluginIdentifier == pluginID {
                    let row = try Self.prepare(db, "INSERT INTO inventory_plugin_components(plugin_id,component_path,component_name,component_kind) VALUES(?,?,?,?);")
                    defer { sqlite3_finalize(row) }
                    Self.bind(pluginID, row, 1); Self.bind(component.destinationPath, row, 2)
                    Self.bind(URL(fileURLWithPath: component.destinationPath).lastPathComponent, row, 3)
                    Self.bind(component.componentKind, row, 4); try Self.step(db, row)
                }
                for bundleID in manifest.associatedBundleIdentifiers {
                    let relation = try Self.prepare(db, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'native');")
                    defer { sqlite3_finalize(relation) }
                    Self.bind(pluginID, relation, 1); Self.bind(bundleID, relation, 2); try Self.step(db, relation)
                }
            }
            let package = try Self.prepare(db, "INSERT INTO managed_packages(managed_package_id,display_name,version,architecture,description,author,maintainer,homepage,icon_path,original_file_name,original_input_sha256,input_format,manifest_id,receipt_id,state,installed_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);")
            defer { sqlite3_finalize(package) }
            let values: [String?] = [record.managedPackageIdentifier, record.displayName, record.version, record.architecture, record.description, record.author, record.maintainer, record.homepage, record.iconPath, record.originalFileName, record.originalInputSHA256, record.inputFormat.rawValue, record.manifestIdentifier, record.receiptIdentifier, record.state.rawValue]
            for (index, value) in values.enumerated() { Self.bind(value, package, Int32(index + 1)) }
            sqlite3_bind_double(package, 16, record.installedAt.timeIntervalSince1970); sqlite3_bind_double(package, 17, record.updatedAt.timeIntervalSince1970)
            try Self.step(db, package)
            for pluginID in record.pluginIdentifiers {
                let link = try Self.prepare(db, "INSERT INTO managed_package_plugins(managed_package_id,plugin_id) VALUES(?,?);")
                defer { sqlite3_finalize(link) }; Self.bind(record.managedPackageIdentifier, link, 1); Self.bind(pluginID, link, 2); try Self.step(db, link)
            }
            if !managedPackageProjectionOnly {
                for bundleID in manifest.associatedBundleIdentifiers {
                    let relation = try Self.prepare(db, "INSERT OR IGNORE INTO managed_package_associated_bundles(managed_package_id,bundle_id) VALUES(?,?);")
                    Self.bind(record.managedPackageIdentifier, relation, 1); Self.bind(bundleID.lowercased(), relation, 2)
                    try Self.step(db, relation); sqlite3_finalize(relation)
                }
                try persistManagedPluginIdentityDescriptors(db, packageIdentifier: record.managedPackageIdentifier,
                    descriptors: manifest.pluginIdentityDescriptors)
                for component in manifest.components {
                    let item = try Self.prepare(db, "INSERT INTO managed_package_components(managed_package_id,plugin_id,source_relative_path,destination_path,component_kind,sha256) VALUES(?,?,?,?,?,?);")
                    defer { sqlite3_finalize(item) }; Self.bind(record.managedPackageIdentifier, item, 1); Self.bind(component.pluginIdentifier, item, 2)
                    Self.bind(component.sourceRelativePath, item, 3); Self.bind(component.destinationPath, item, 4); Self.bind(component.componentKind, item, 5); Self.bind(component.sha256, item, 6); try Self.step(db, item)
                }
            }
            if !managedPackageProjectionOnly {
                let receiptRow = try Self.prepare(db, "INSERT INTO managed_install_receipts(receipt_id,managed_package_id,manifest_id,transaction_id,verified_artifact_count,installed_at,deployment_verified,deployment_receipt,identity_snapshot_sha256) VALUES(?,?,?,?,?,?,1,?,?);")
                defer { sqlite3_finalize(receiptRow) }; Self.bind(receipt.receiptIdentifier, receiptRow, 1); Self.bind(record.managedPackageIdentifier, receiptRow, 2)
                Self.bind(receipt.manifestIdentifier, receiptRow, 3); Self.bind(receipt.transactionIdentifier, receiptRow, 4)
                sqlite3_bind_int(receiptRow, 5, Int32(expected.count)); sqlite3_bind_double(receiptRow, 6, receipt.installedAt.timeIntervalSince1970)
                if let deploymentReceipt = receipt.deploymentReceipt {
                    let blob = try JSONEncoder().encode(deploymentReceipt)
                    _ = blob.withUnsafeBytes { bytes in sqlite3_bind_blob(receiptRow, 7, bytes.baseAddress, Int32(blob.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
                } else { sqlite3_bind_null(receiptRow, 7) }
                Self.bind(receipt.identitySnapshotSHA256, receiptRow, 8)
                try Self.step(db, receiptRow)
                for (path, digest) in receipt.verifiedArtifactSHA256 {
                    let artifact = try Self.prepare(db, "INSERT INTO managed_install_receipt_artifacts(receipt_id,destination_path,sha256) VALUES(?,?,?);")
                    defer { sqlite3_finalize(artifact) }; Self.bind(receipt.receiptIdentifier, artifact, 1); Self.bind(path, artifact, 2); Self.bind(digest, artifact, 3); try Self.step(db, artifact)
                }
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    private func persistManagedPluginIdentityDescriptors(_ db: OpaquePointer, packageIdentifier: String,
        descriptors: [ManagedPluginIdentityDescriptor]) throws {
        let clear = try Self.prepare(db, "DELETE FROM managed_plugin_identity_descriptors WHERE managed_package_id=?;")
        Self.bind(packageIdentifier, clear, 1); try Self.step(db, clear); sqlite3_finalize(clear)
        for descriptor in descriptors {
            let row = try Self.prepare(db, "INSERT INTO managed_plugin_identity_descriptors(managed_package_id,plugin_id,display_name,product_identifier,debian_package_id,product_version,architecture,source_kind,original_file_name,original_input_sha256,debian_version,debian_architecture,repository_id,repository_name,repository_component,package_filename,download_url,repository_trust) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);")
            let source = descriptor.source
            let values: [String?] = [packageIdentifier, descriptor.pluginIdentifier, descriptor.displayName,
                descriptor.productIdentifier, descriptor.debianPackageIdentifier, descriptor.productVersion,
                descriptor.architecture, source.kind.rawValue, source.originalFileName, source.originalInputSHA256,
                source.debianVersion, source.debianArchitecture, source.repositoryIdentifier, source.repositoryName,
                source.repositoryComponent, source.packageFilename, source.downloadURL, source.repositoryTrust.rawValue]
            for (index, value) in values.enumerated() { Self.bind(value, row, Int32(index + 1)) }
            try Self.step(db, row); sqlite3_finalize(row)
            for (index, evidence) in descriptor.versionEvidence.enumerated() {
                let item = try Self.prepare(db, "INSERT INTO managed_plugin_version_evidence(managed_package_id,plugin_id,evidence_index,value,kind,origin,confidence,component_path) VALUES(?,?,?,?,?,?,?,?);")
                Self.bind(packageIdentifier, item, 1); Self.bind(descriptor.pluginIdentifier, item, 2); sqlite3_bind_int(item, 3, Int32(index))
                Self.bind(evidence.value, item, 4); Self.bind(evidence.kind.rawValue, item, 5)
                Self.bind(evidence.origin.rawValue, item, 6); Self.bind(evidence.confidence.rawValue, item, 7)
                Self.bind(evidence.componentRelativePath, item, 8); try Self.step(db, item); sqlite3_finalize(item)
            }
            for (index, dylib) in descriptor.dylibs.enumerated() {
                let item = try Self.prepare(db, "INSERT INTO managed_plugin_dylib_evidence(managed_package_id,plugin_id,evidence_index,component_path,sha256,architecture,mach_o_uuid,install_name,current_version_raw,compatibility_version_raw,source_version_raw,platform,minimum_os,analyzer_version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?);")
                Self.bind(packageIdentifier, item, 1); Self.bind(descriptor.pluginIdentifier, item, 2); sqlite3_bind_int(item, 3, Int32(index))
                Self.bind(dylib.componentRelativePath, item, 4); Self.bind(dylib.sha256, item, 5); Self.bind(dylib.architecture, item, 6)
                Self.bind(dylib.machOUUID, item, 7); Self.bind(dylib.installName, item, 8)
                if let value = dylib.currentVersionRaw { sqlite3_bind_int64(item, 9, sqlite3_int64(value)) } else { sqlite3_bind_null(item, 9) }
                if let value = dylib.compatibilityVersionRaw { sqlite3_bind_int64(item, 10, sqlite3_int64(value)) } else { sqlite3_bind_null(item, 10) }
                Self.bind(dylib.sourceVersionRaw, item, 11)
                if let value = dylib.platform { sqlite3_bind_int64(item, 12, sqlite3_int64(value)) } else { sqlite3_bind_null(item, 12) }
                if let value = dylib.minimumOS { sqlite3_bind_int64(item, 13, sqlite3_int64(value)) } else { sqlite3_bind_null(item, 13) }
                Self.bind(dylib.analyzerVersion, item, 14); try Self.step(db, item); sqlite3_finalize(item)
            }
            for (index, plist) in descriptor.plists.enumerated() {
                let item = try Self.prepare(db, "INSERT INTO managed_plugin_plist_evidence(managed_package_id,plugin_id,evidence_index,component_path,sha256,provenance,generator_version,analysis_evidence_id) VALUES(?,?,?,?,?,?,?,?);")
                Self.bind(packageIdentifier, item, 1); Self.bind(descriptor.pluginIdentifier, item, 2); sqlite3_bind_int(item, 3, Int32(index))
                Self.bind(plist.componentRelativePath, item, 4); Self.bind(plist.sha256, item, 5)
                Self.bind(plist.provenance.rawValue, item, 6); Self.bind(plist.generatorVersion, item, 7)
                Self.bind(plist.analysisEvidenceIdentifier, item, 8); try Self.step(db, item); sqlite3_finalize(item)
                for target in plist.targetBundleIdentifiers {
                    let targetRow = try Self.prepare(db, "INSERT INTO managed_plugin_plist_targets(managed_package_id,plugin_id,evidence_index,target_bundle_id) VALUES(?,?,?,?);")
                    Self.bind(packageIdentifier, targetRow, 1); Self.bind(descriptor.pluginIdentifier, targetRow, 2)
                    sqlite3_bind_int(targetRow, 3, Int32(index)); Self.bind(target, targetRow, 4)
                    try Self.step(db, targetRow); sqlite3_finalize(targetRow)
                }
            }
        }
    }

    private func loadManagedPluginIdentityDescriptors(_ db: OpaquePointer, packageIdentifier: String) throws -> [ManagedPluginIdentityDescriptor] {
        let query = try Self.prepare(db, "SELECT plugin_id,display_name,product_identifier,debian_package_id,product_version,architecture,source_kind,original_file_name,original_input_sha256,debian_version,debian_architecture,repository_id,repository_name,repository_component,package_filename,download_url,repository_trust FROM managed_plugin_identity_descriptors WHERE managed_package_id=? ORDER BY plugin_id;")
        defer { sqlite3_finalize(query) }; Self.bind(packageIdentifier, query, 1)
        var descriptors: [ManagedPluginIdentityDescriptor] = []
        while sqlite3_step(query) == SQLITE_ROW {
            let pluginID = Self.text(query, 0) ?? ""
            let source = ManagedPluginSourceProvenance(kind: ManagedPluginSourceKind(rawValue: Self.text(query, 6) ?? "localImport") ?? .localImport,
                originalFileName: Self.text(query, 7), originalInputSHA256: Self.text(query, 8),
                debianPackageIdentifier: Self.text(query, 3), debianVersion: Self.text(query, 9), debianArchitecture: Self.text(query, 10),
                repositoryIdentifier: Self.text(query, 11), repositoryName: Self.text(query, 12), repositoryComponent: Self.text(query, 13),
                packageFilename: Self.text(query, 14), downloadURL: Self.text(query, 15),
                repositoryTrust: ManagedPluginRepositoryTrust(rawValue: Self.text(query, 16) ?? "unknown") ?? .unknown)
            var versions: [ManagedPluginVersionEvidence] = []
            let versionRows = try Self.prepare(db, "SELECT value,kind,origin,confidence,component_path FROM managed_plugin_version_evidence WHERE managed_package_id=? AND plugin_id=? ORDER BY evidence_index;")
            Self.bind(packageIdentifier, versionRows, 1); Self.bind(pluginID, versionRows, 2)
            while sqlite3_step(versionRows) == SQLITE_ROW {
                versions.append(.init(value: Self.text(versionRows, 0) ?? "",
                    kind: ManagedPluginVersionKind(rawValue: Self.text(versionRows, 1) ?? "unknown") ?? .unknown,
                    origin: ManagedPluginVersionOrigin(rawValue: Self.text(versionRows, 2) ?? "binaryString") ?? .binaryString,
                    confidence: EvidenceConfidence(rawValue: Self.text(versionRows, 3) ?? "unavailable") ?? .unavailable,
                    componentRelativePath: Self.text(versionRows, 4)))
            }
            sqlite3_finalize(versionRows)
            var dylibs: [ManagedPluginDylibIdentity] = []
            let dylibRows = try Self.prepare(db, "SELECT component_path,sha256,architecture,mach_o_uuid,install_name,current_version_raw,compatibility_version_raw,source_version_raw,platform,minimum_os,analyzer_version FROM managed_plugin_dylib_evidence WHERE managed_package_id=? AND plugin_id=? ORDER BY evidence_index;")
            Self.bind(packageIdentifier, dylibRows, 1); Self.bind(pluginID, dylibRows, 2)
            while sqlite3_step(dylibRows) == SQLITE_ROW {
                dylibs.append(.init(componentRelativePath: Self.text(dylibRows, 0) ?? "", sha256: Self.text(dylibRows, 1) ?? "",
                    architecture: Self.text(dylibRows, 2) ?? "unknown", machOUUID: Self.text(dylibRows, 3), installName: Self.text(dylibRows, 4),
                    currentVersionRaw: sqlite3_column_type(dylibRows, 5) == SQLITE_NULL ? nil : UInt32(sqlite3_column_int64(dylibRows, 5)),
                    compatibilityVersionRaw: sqlite3_column_type(dylibRows, 6) == SQLITE_NULL ? nil : UInt32(sqlite3_column_int64(dylibRows, 6)),
                    sourceVersionRaw: Self.text(dylibRows, 7),
                    platform: sqlite3_column_type(dylibRows, 8) == SQLITE_NULL ? nil : UInt32(sqlite3_column_int64(dylibRows, 8)),
                    minimumOS: sqlite3_column_type(dylibRows, 9) == SQLITE_NULL ? nil : UInt32(sqlite3_column_int64(dylibRows, 9)),
                    analyzerVersion: Self.text(dylibRows, 10)))
            }
            sqlite3_finalize(dylibRows)
            var plists: [ManagedPluginPlistIdentity] = []
            let plistRows = try Self.prepare(db, "SELECT evidence_index,component_path,sha256,provenance,generator_version,analysis_evidence_id FROM managed_plugin_plist_evidence WHERE managed_package_id=? AND plugin_id=? ORDER BY evidence_index;")
            Self.bind(packageIdentifier, plistRows, 1); Self.bind(pluginID, plistRows, 2)
            while sqlite3_step(plistRows) == SQLITE_ROW {
                let index = sqlite3_column_int(plistRows, 0)
                let targetsQuery = try Self.prepare(db, "SELECT target_bundle_id FROM managed_plugin_plist_targets WHERE managed_package_id=? AND plugin_id=? AND evidence_index=? ORDER BY target_bundle_id;")
                Self.bind(packageIdentifier, targetsQuery, 1); Self.bind(pluginID, targetsQuery, 2); sqlite3_bind_int(targetsQuery, 3, index)
                var targets: [String] = []
                while sqlite3_step(targetsQuery) == SQLITE_ROW { if let value = Self.text(targetsQuery, 0) { targets.append(value) } }
                sqlite3_finalize(targetsQuery)
                plists.append(.init(componentRelativePath: Self.text(plistRows, 1) ?? "", sha256: Self.text(plistRows, 2) ?? "",
                    provenance: ManagedPluginPlistProvenance(rawValue: Self.text(plistRows, 3) ?? "native") ?? .native,
                    generatorVersion: Self.text(plistRows, 4), analysisEvidenceIdentifier: Self.text(plistRows, 5), targetBundleIdentifiers: targets))
            }
            sqlite3_finalize(plistRows)
            descriptors.append(.init(pluginIdentifier: pluginID, displayName: Self.text(query, 1) ?? "",
                productIdentifier: Self.text(query, 2), debianPackageIdentifier: Self.text(query, 3),
                productVersion: Self.text(query, 4), architecture: Self.text(query, 5), source: source,
                versionEvidence: versions, dylibs: dylibs, plists: plists))
        }
        return descriptors
    }

    /// Atomically swaps the E8 Manifest/Receipt after E6 has completed and verified a
    /// compare-and-swap deployment. Package and Plugin identities remain stable.
    public func replaceManagedPackage(_ record: ManagedPackageRecord, manifest: ManagedPackageManifest,
                                      receipt: ManagedInstallReceipt, expectedPreviousReceiptIdentifier: String) async throws {
        guard record.managedPackageIdentifier == manifest.managedPackageIdentifier,
              record.managedPackageIdentifier.hasPrefix("im.managed."),
              record.manifestIdentifier == manifest.manifestIdentifier,
              record.receiptIdentifier == receipt.receiptIdentifier,
              record.pluginIdentifiers == manifest.pluginIdentifiers,
              record.inputFormat == manifest.inputFormat,
              record.originalFileName == manifest.originalFileName,
              record.originalInputSHA256 == manifest.originalInputSHA256,
              record.pluginIdentityDescriptors == manifest.pluginIdentityDescriptors,
              manifest.pluginIdentityDescriptors.allSatisfy({ $0.source.kind != .repositoryDownload ||
                  ($0.source.repositoryTrust == .authenticated && $0.debianPackageIdentifier?.isEmpty == false && $0.source.debianVersion?.isEmpty == false) }),
              record.state == .installed, !manifest.components.isEmpty,
              Set(manifest.components.map(\.destinationPath)).count == manifest.components.count,
              manifest.components.allSatisfy({ component in
                  let sourceParts = component.sourceRelativePath.split(separator: "/", omittingEmptySubsequences: false)
                  let destinationParts = component.destinationPath.split(separator: "/", omittingEmptySubsequences: false)
                  return record.pluginIdentifiers.contains(component.pluginIdentifier) &&
                      !component.sourceRelativePath.hasPrefix("/") && !sourceParts.contains("..") && !component.sourceRelativePath.contains("\\") &&
                      component.destinationPath.hasPrefix("/") && !destinationParts.contains("..") &&
                      component.sha256.count == 64 && component.sha256.allSatisfy(\.isHexDigit)
              }),
              receipt.isDeploymentVerified, receipt.manifestIdentifier == manifest.manifestIdentifier,
              let deployment = receipt.deploymentReceipt,
              deployment.transactionID == receipt.transactionIdentifier,
              deployment.completedOperationCount == manifest.components.count,
              deployment.artifacts.count == manifest.components.count else {
            throw ManagedPackageRegistrationError.invalidIdentity
        }
        let expected = Dictionary(uniqueKeysWithValues: manifest.components.map { ($0.destinationPath, $0.sha256.lowercased()) })
        let observed = Dictionary(uniqueKeysWithValues: deployment.artifacts.map { ($0.destinationPath, $0.installedSHA256.lowercased()) })
        guard expected.count == manifest.components.count, observed == expected,
              receipt.verifiedArtifactSHA256 == expected,
              expected.values.allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }) else {
            throw ManagedPackageRegistrationError.artifactMismatch
        }
        let identityDigest = ManagedPluginIdentityDigest.sha256(manifest.pluginIdentityDescriptors)
        guard receipt.identitySnapshotSHA256 == identityDigest else { throw ManagedPackageRegistrationError.invalidIdentity }
        let db = try requireDB()
        let current = try Self.prepare(db, "SELECT receipt_id FROM managed_packages WHERE managed_package_id=? AND state='installed' LIMIT 1;")
        Self.bind(record.managedPackageIdentifier, current, 1)
        let currentReceipt = sqlite3_step(current) == SQLITE_ROW ? Self.text(current, 0) : nil
        sqlite3_finalize(current)
        guard currentReceipt == expectedPreviousReceiptIdentifier else {
            throw ManagedPackageLifecycleStoreError.receiptUnavailable
        }
        let links = try Self.prepare(db, "SELECT plugin_id FROM managed_package_plugins WHERE managed_package_id=? ORDER BY plugin_id;")
        Self.bind(record.managedPackageIdentifier, links, 1)
        var existingPlugins: [String] = []
        while sqlite3_step(links) == SQLITE_ROW { if let id = Self.text(links, 0) { existingPlugins.append(id) } }
        sqlite3_finalize(links)
        guard existingPlugins == record.pluginIdentifiers.sorted() else {
            throw ManagedPackageRegistrationError.invalidIdentity
        }
        try Self.begin(db)
        do {
            let update = try Self.prepare(db, "UPDATE managed_packages SET display_name=?,version=?,architecture=?,description=?,author=?,maintainer=?,homepage=?,icon_path=?,original_file_name=?,original_input_sha256=?,input_format=?,manifest_id=?,receipt_id=?,state='installed',updated_at=? WHERE managed_package_id=? AND receipt_id=?;")
            let values: [String?] = [record.displayName, record.version, record.architecture, record.description, record.author,
                record.maintainer, record.homepage, record.iconPath, record.originalFileName, record.originalInputSHA256,
                record.inputFormat.rawValue, record.manifestIdentifier, record.receiptIdentifier]
            for (index, value) in values.enumerated() { Self.bind(value, update, Int32(index + 1)) }
            sqlite3_bind_double(update, 14, record.updatedAt.timeIntervalSince1970)
            Self.bind(record.managedPackageIdentifier, update, 15); Self.bind(expectedPreviousReceiptIdentifier, update, 16)
            try Self.step(db, update); sqlite3_finalize(update)
            guard sqlite3_changes(db) == 1 else { throw ManagedPackageLifecycleStoreError.receiptUnavailable }

            if !managedPackageProjectionOnly {
                let oldArtifacts = try Self.prepare(db, "DELETE FROM managed_install_receipt_artifacts WHERE receipt_id=?;")
                Self.bind(expectedPreviousReceiptIdentifier, oldArtifacts, 1); try Self.step(db, oldArtifacts); sqlite3_finalize(oldArtifacts)
                let oldReceipt = try Self.prepare(db, "DELETE FROM managed_install_receipts WHERE receipt_id=? AND managed_package_id=?;")
                Self.bind(expectedPreviousReceiptIdentifier, oldReceipt, 1); Self.bind(record.managedPackageIdentifier, oldReceipt, 2)
                try Self.step(db, oldReceipt); sqlite3_finalize(oldReceipt)
            }
            if !managedPackageProjectionOnly {
                let oldComponents = try Self.prepare(db, "DELETE FROM managed_package_components WHERE managed_package_id=?;")
                Self.bind(record.managedPackageIdentifier, oldComponents, 1); try Self.step(db, oldComponents); sqlite3_finalize(oldComponents)
                let oldAssociations = try Self.prepare(db, "DELETE FROM managed_package_associated_bundles WHERE managed_package_id=?;")
                Self.bind(record.managedPackageIdentifier, oldAssociations, 1); try Self.step(db, oldAssociations); sqlite3_finalize(oldAssociations)
                try persistManagedPluginIdentityDescriptors(db, packageIdentifier: record.managedPackageIdentifier,
                    descriptors: manifest.pluginIdentityDescriptors)
            }


            for pluginID in record.pluginIdentifiers {
                let clear = try Self.prepare(db, "DELETE FROM inventory_plugin_components WHERE plugin_id=?;")
                Self.bind(pluginID, clear, 1); try Self.step(db, clear); sqlite3_finalize(clear)
                let clearRelations = try Self.prepare(db, "DELETE FROM inventory_plugin_relations WHERE plugin_id=? AND relation_kind='native';")
                Self.bind(pluginID, clearRelations, 1); try Self.step(db, clearRelations); sqlite3_finalize(clearRelations)
                for bundleID in manifest.associatedBundleIdentifiers {
                    let relation = try Self.prepare(db, "INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'native');")
                    Self.bind(pluginID, relation, 1); Self.bind(bundleID, relation, 2)
                    try Self.step(db, relation); sqlite3_finalize(relation)
                }
                let identity = record.pluginIdentityDescriptors.first { $0.pluginIdentifier.caseInsensitiveCompare(pluginID) == .orderedSame }
                let debianPackageID = identity?.debianPackageIdentifier ?? identity?.source.debianPackageIdentifier
                let debianVersion = identity?.source.debianVersion ?? identity?.versionEvidence.first(where: { $0.kind == .debianPackageVersion })?.value
                let debianArchitecture = identity?.source.debianArchitecture
                let updatePlugin = try Self.prepare(db, "UPDATE inventory_plugins SET display_name=?,package_id=?,version=?,architecture=?,updated_at=? WHERE plugin_id=? AND ownership='injectManager';")
                Self.bind(record.displayName, updatePlugin, 1); Self.bind(debianPackageID, updatePlugin, 2)
                Self.bind(debianVersion ?? record.version, updatePlugin, 3)
                Self.bind(debianArchitecture ?? (debianPackageID == nil ? record.architecture : nil), updatePlugin, 4)
                sqlite3_bind_double(updatePlugin, 5, record.updatedAt.timeIntervalSince1970)
                Self.bind(pluginID, updatePlugin, 6); try Self.step(db, updatePlugin); sqlite3_finalize(updatePlugin)
                for component in manifest.components where component.pluginIdentifier == pluginID {
                    let row = try Self.prepare(db, "INSERT INTO inventory_plugin_components(plugin_id,component_path,component_name,component_kind) VALUES(?,?,?,?);")
                    Self.bind(pluginID, row, 1); Self.bind(component.destinationPath, row, 2)
                    Self.bind(URL(fileURLWithPath: component.destinationPath).lastPathComponent, row, 3)
                    Self.bind(component.componentKind, row, 4); try Self.step(db, row); sqlite3_finalize(row)
                }
            }
            
            if !managedPackageProjectionOnly {
                for bundleID in manifest.associatedBundleIdentifiers {
                    let association = try Self.prepare(db, "INSERT OR IGNORE INTO managed_package_associated_bundles(managed_package_id,bundle_id) VALUES(?,?);")
                    Self.bind(record.managedPackageIdentifier, association, 1); Self.bind(bundleID.lowercased(), association, 2)
                    try Self.step(db, association); sqlite3_finalize(association)
                }
                for component in manifest.components {
                    let row = try Self.prepare(db, "INSERT INTO managed_package_components(managed_package_id,plugin_id,source_relative_path,destination_path,component_kind,sha256) VALUES(?,?,?,?,?,?);")
                    Self.bind(record.managedPackageIdentifier, row, 1); Self.bind(component.pluginIdentifier, row, 2)
                    Self.bind(component.sourceRelativePath, row, 3); Self.bind(component.destinationPath, row, 4)
                    Self.bind(component.componentKind, row, 5); Self.bind(component.sha256, row, 6); try Self.step(db, row); sqlite3_finalize(row)
                }
            }
            if !managedPackageProjectionOnly {
                let receiptRow = try Self.prepare(db, "INSERT INTO managed_install_receipts(receipt_id,managed_package_id,manifest_id,transaction_id,verified_artifact_count,installed_at,deployment_verified,deployment_receipt,identity_snapshot_sha256) VALUES(?,?,?,?,?,?,1,?,?);")
                Self.bind(receipt.receiptIdentifier, receiptRow, 1); Self.bind(record.managedPackageIdentifier, receiptRow, 2)
                Self.bind(receipt.manifestIdentifier, receiptRow, 3); Self.bind(receipt.transactionIdentifier, receiptRow, 4)
                sqlite3_bind_int(receiptRow, 5, Int32(expected.count)); sqlite3_bind_double(receiptRow, 6, receipt.installedAt.timeIntervalSince1970)
                let blob = try JSONEncoder().encode(deployment)
                _ = blob.withUnsafeBytes { bytes in sqlite3_bind_blob(receiptRow, 7, bytes.baseAddress, Int32(blob.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
                Self.bind(receipt.identitySnapshotSHA256, receiptRow, 8)
                try Self.step(db, receiptRow); sqlite3_finalize(receiptRow)
                for (path, digest) in expected {
                    let artifact = try Self.prepare(db, "INSERT INTO managed_install_receipt_artifacts(receipt_id,destination_path,sha256) VALUES(?,?,?);")
                    Self.bind(receipt.receiptIdentifier, artifact, 1); Self.bind(path, artifact, 2); Self.bind(digest, artifact, 3)
                    try Self.step(db, artifact); sqlite3_finalize(artifact)
                }
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    /// Reconciles previously registered Managed identities against their immutable
    /// deployment receipt and current component bytes. It never creates ownership.
    public func updateManagedPackageProjectionState(packageIdentifier: String, state: ManagedPackageInventoryState) async throws {
        let db = try requireDB()
        try Self.begin(db)
        do {
            try Self.updateManagedState(db, packageID: packageIdentifier, state: state)
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func reconcileManagedPackages() async throws -> ManagedPackageReconciliationReport {
        if managedPackageProjectionOnly {
            return ManagedPackageReconciliationReport(checkedPackageCount: 0, installedCount: 0,
                modifiedCount: 0, partiallyMissingCount: 0, needsReconciliationCount: 0,
                warnings: ["E8 Managed Package rows are projections; reconciliation authority belongs to E6."])
        }
        return try reconcileManagedPackages(in: requireDB())
    }

    private func reconcileManagedPackages(in db: OpaquePointer) throws -> ManagedPackageReconciliationReport {
        let packages = try Self.prepare(db, "SELECT managed_package_id,receipt_id,manifest_id FROM managed_packages ORDER BY managed_package_id;")
        defer { sqlite3_finalize(packages) }
        var checked = 0, installed = 0, modified = 0, missing = 0, needs = 0
        var warnings: [String] = []
        var pendingStates: [(String, ManagedPackageInventoryState)] = []
        while true {
            let rc = sqlite3_step(packages)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw Self.error(db) }
            let packageID = Self.text(packages, 0) ?? ""
            let receiptID = Self.text(packages, 1) ?? ""
            let manifestID = Self.text(packages, 2) ?? ""
            checked += 1

            let receipt = try Self.prepare(db, "SELECT manifest_id,deployment_verified,verified_artifact_count,deployment_receipt FROM managed_install_receipts WHERE receipt_id=? AND managed_package_id=? LIMIT 1;")
            Self.bind(receiptID, receipt, 1); Self.bind(packageID, receipt, 2)
            let receiptFound = sqlite3_step(receipt) == SQLITE_ROW
            let receiptManifestID = receiptFound ? Self.text(receipt, 0) : nil
            let receiptVerified = receiptFound && sqlite3_column_int(receipt, 1) == 1
            let receiptArtifactCount = receiptFound ? Int(sqlite3_column_int(receipt, 2)) : 0
            let hasFullDeploymentReceipt = receiptFound && sqlite3_column_type(receipt, 3) != SQLITE_NULL
            sqlite3_finalize(receipt)
            guard receiptFound, receiptManifestID == manifestID, receiptVerified, receiptArtifactCount > 0, hasFullDeploymentReceipt else {
                needs += 1; warnings.append("Managed Package 凭证关系异常或缺少完整 E6 部署回执，保留身份并标记待对账：\(packageID)")
                pendingStates.append((packageID, .needsReconciliation))
                continue
            }

            let artifacts = try Self.prepare(db, "SELECT destination_path,sha256 FROM managed_package_components WHERE managed_package_id=? ORDER BY destination_path;")
            Self.bind(packageID, artifacts, 1)
            var expected: [String: String] = [:]
            while sqlite3_step(artifacts) == SQLITE_ROW {
                if let path = Self.text(artifacts, 0), let digest = Self.text(artifacts, 1) { expected[path] = digest.lowercased() }
            }
            sqlite3_finalize(artifacts)
            let receiptArtifacts = try Self.prepare(db, "SELECT destination_path,sha256 FROM managed_install_receipt_artifacts WHERE receipt_id=?;")
            Self.bind(receiptID, receiptArtifacts, 1)
            var recorded: [String: String] = [:]
            while sqlite3_step(receiptArtifacts) == SQLITE_ROW {
                if let path = Self.text(receiptArtifacts, 0), let digest = Self.text(receiptArtifacts, 1) { recorded[path] = digest.lowercased() }
            }
            sqlite3_finalize(receiptArtifacts)
            guard !expected.isEmpty, expected.count == receiptArtifactCount, expected == recorded,
                  expected.values.allSatisfy({ $0.count == 64 && $0.allSatisfy(\.isHexDigit) }) else {
                needs += 1; warnings.append("Managed Package Manifest/Receipt 组件清单不一致：\(packageID)")
                pendingStates.append((packageID, .needsReconciliation))
                continue
            }

            var missingCount = 0, modifiedCount = 0, unverifiableCount = 0
            for (path, digest) in expected {
                let url = URL(fileURLWithPath: path)
                do {
                    guard let data = try DurablePOSIXFile.readInventoryArtifact(url) else { missingCount += 1; continue }
                    if SHA256Hasher.hash(data) != digest { modifiedCount += 1 }
                } catch {
                    unverifiableCount += 1
                    warnings.append("Managed Package 组件无法安全核验，保留身份并要求对账：\(packageID) / \(path)")
                }
            }
            let state: ManagedPackageInventoryState
            if missingCount > 0 { state = .partiallyMissing; missing += 1 }
            else if unverifiableCount > 0 { state = .needsReconciliation; needs += 1; warnings.append("Managed Package 含无法按文件摘要核验的目录组件：\(packageID)") }
            else if modifiedCount > 0 { state = .modified; modified += 1 }
            else { state = .installed; installed += 1 }
            pendingStates.append((packageID, state))
        }
        if !pendingStates.isEmpty {
            try Self.begin(db)
            do {
                for (packageID, state) in pendingStates { try Self.updateManagedState(db, packageID: packageID, state: state) }
                try Self.exec(db, "COMMIT;")
            } catch {
                try? Self.exec(db, "ROLLBACK;")
                throw error
            }
        }
        return ManagedPackageReconciliationReport(checkedPackageCount: checked, installedCount: installed,
            modifiedCount: modified, partiallyMissingCount: missing, needsReconciliationCount: needs, warnings: warnings)
        }

    private static func updateManagedState(_ db: OpaquePointer, packageID: String, state: ManagedPackageInventoryState) throws {
        let statement = try prepare(db, "UPDATE managed_packages SET state=?,updated_at=? WHERE managed_package_id=?;")
        defer { sqlite3_finalize(statement) }
        bind(state.rawValue, statement, 1); sqlite3_bind_double(statement, 2, Date().timeIntervalSince1970); bind(packageID, statement, 3)
        try step(db, statement)
    }

    public func filterPolicyBaseline(path: String) async throws -> FilterPolicyBaseline? {
        let db = try requireDB()
        let statement = try Self.prepare(db, "SELECT original_filter_sha256,original_bundles_json,created_at FROM filter_policy_baselines WHERE canonical_path=?;")
        defer { sqlite3_finalize(statement) }
        Self.bind(URL(fileURLWithPath: path).standardizedFileURL.path, statement, 1)
        guard sqlite3_step(statement) == SQLITE_ROW,
              let digest = Self.text(statement, 0), let json = Self.text(statement, 1) else { return nil }
        let bundles = try JSONDecoder().decode([String].self, from: Data(json.utf8))
        return FilterPolicyBaseline(canonicalPath: path, originalFilterSHA256: digest,
            originalBundles: bundles, createdAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 2)))
    }

    public func saveFilterPolicyBaselineIfAbsent(_ baseline: FilterPolicyBaseline) async throws -> FilterPolicyBaseline {
        let db = try requireDB()
        let encoded = try JSONEncoder().encode(baseline.originalBundles)
        try Self.begin(db)
        do {
            let insert = try Self.prepare(db, "INSERT OR IGNORE INTO filter_policy_baselines(canonical_path,original_filter_sha256,original_bundles_json,created_at) VALUES(?,?,?,?);")
            Self.bind(baseline.canonicalPath, insert, 1); Self.bind(baseline.originalFilterSHA256, insert, 2)
            Self.bind(String(decoding: encoded, as: UTF8.self), insert, 3); sqlite3_bind_double(insert, 4, baseline.createdAt.timeIntervalSince1970)
            try Self.step(db, insert); sqlite3_finalize(insert)
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
        guard let stored = try await filterPolicyBaseline(path: baseline.canonicalPath) else {
            throw SQLiteInventoryRepositoryError.open("Filter baseline persistence failed")
        }
        return stored
    }

    public func markFilterPolicyPending(pluginIdentifiers: [String], generation: String) async throws {
        let ids = Array(Set(pluginIdentifiers.map { $0.lowercased() })).sorted()
        guard !ids.isEmpty else { return }
        let db = try requireDB(); try Self.begin(db)
        do {
            let statement = try Self.prepare(db, "INSERT INTO filter_policy_deployments(plugin_id,generation,state,last_error,receipt,updated_at) VALUES(?,?,'pending',NULL,NULL,?) ON CONFLICT(plugin_id) DO UPDATE SET generation=excluded.generation,state='pending',last_error=NULL,receipt=NULL,updated_at=excluded.updated_at;")
            defer { sqlite3_finalize(statement) }
            for id in ids {
                sqlite3_reset(statement); sqlite3_clear_bindings(statement)
                Self.bind(id, statement, 1); Self.bind(generation, statement, 2); sqlite3_bind_double(statement, 3, Date().timeIntervalSince1970)
                try Self.step(db, statement)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func markFilterPolicyApplied(pluginIdentifiers: [String], generation: String, receipt: Data) async throws {
        let db = try requireDB(); try Self.begin(db)
        do {
            let statement = try Self.prepare(db, "UPDATE filter_policy_deployments SET state='applied',last_error=NULL,receipt=?,updated_at=? WHERE plugin_id=? AND generation=?;")
            defer { sqlite3_finalize(statement) }
            for id in Set(pluginIdentifiers.map { $0.lowercased() }) {
                sqlite3_reset(statement); sqlite3_clear_bindings(statement)
                _ = receipt.withUnsafeBytes { bytes in sqlite3_bind_blob(statement, 1, bytes.baseAddress, Int32(receipt.count), unsafeBitCast(-1, to: sqlite3_destructor_type.self)) }
                sqlite3_bind_double(statement, 2, Date().timeIntervalSince1970); Self.bind(id, statement, 3); Self.bind(generation, statement, 4)
                try Self.step(db, statement)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func recordFilterPolicyFailure(pluginIdentifiers: [String], generation: String, message: String) async throws {
        let db = try requireDB()
        let statement = try Self.prepare(db, "UPDATE filter_policy_deployments SET state='pending',last_error=?,updated_at=? WHERE plugin_id=? AND generation=?;")
        defer { sqlite3_finalize(statement) }
        for id in Set(pluginIdentifiers.map { $0.lowercased() }) {
            sqlite3_reset(statement); sqlite3_clear_bindings(statement)
            Self.bind(String(message.prefix(2048)), statement, 1); sqlite3_bind_double(statement, 2, Date().timeIntervalSince1970)
            Self.bind(id, statement, 3); Self.bind(generation, statement, 4); try Self.step(db, statement)
        }
    }

    public func pendingFilterPolicyPluginIdentifiers() async throws -> [String] {
        let db = try requireDB()
        let statement = try Self.prepare(db, "SELECT plugin_id FROM filter_policy_deployments WHERE state='pending' ORDER BY plugin_id;")
        defer { sqlite3_finalize(statement) }
        var result: [String] = []
        while sqlite3_step(statement) == SQLITE_ROW { if let id = Self.text(statement, 0) { result.append(id) } }
        return result
    }

    public func injectionPolicy() async throws -> InventoryInjectionPolicy {
        let db = try requireDB()
        var global: [String: Bool] = [:]
        let packageGlobals = try Self.prepare(db, "SELECT p.plugin_id,s.global_enabled FROM inventory_plugins p JOIN package_injection_settings s ON s.package_group_id=p.package_group_id;")
        defer { sqlite3_finalize(packageGlobals) }
        while sqlite3_step(packageGlobals) == SQLITE_ROW { if let id = Self.text(packageGlobals, 0) { global[id.lowercased()] = sqlite3_column_int(packageGlobals, 1) != 0 } }
        var overrides: [String: Bool] = [:]
        let apps = try Self.prepare(db, "SELECT plugin_id,bundle_id,enabled FROM application_plugin_settings;")
        defer { sqlite3_finalize(apps) }
        while sqlite3_step(apps) == SQLITE_ROW {
            if let plugin = Self.text(apps, 0), let bundle = Self.text(apps, 1) {
                overrides[InventoryInjectionPolicy.key(pluginIdentifier: plugin, bundleIdentifier: bundle)] = sqlite3_column_int(apps, 2) != 0
            }
        }
        return InventoryInjectionPolicy(globalEnabledByPlugin: global, appOverrides: overrides)
    }

    /// One Package-level user action updates every Plugin identity in a single SQLite transaction.
    public func setPackageGlobalEnabled(_ enabled: Bool, pluginIdentifiers: [String]) async throws {
        let identifiers = Array(Set(pluginIdentifiers))
        guard !identifiers.isEmpty else { return }
        let handle = try requireDB(); try Self.begin(handle)
        do {
            var packageGroups = Set<String>()
            let lookup = try Self.prepare(handle, "SELECT package_group_id FROM inventory_plugins WHERE plugin_id=?;")
            defer { sqlite3_finalize(lookup) }
            for identifier in identifiers {
                sqlite3_reset(lookup); sqlite3_clear_bindings(lookup); Self.bind(identifier, lookup, 1)
                guard sqlite3_step(lookup) == SQLITE_ROW, let group = Self.text(lookup, 0), !group.isEmpty else {
                    throw InjectionConfigurationError.pluginNotFound(identifier)
                }
                packageGroups.insert(group)
            }
            guard packageGroups.count == 1 else { throw InjectionConfigurationError.pluginNotFound("所选 Plugin 不属于同一个 Package") }
            guard let group = packageGroups.first else { throw InjectionConfigurationError.pluginNotFound("Package identity unavailable") }
            let update = try Self.prepare(handle, "INSERT INTO package_injection_settings(package_group_id,global_enabled,updated_at) VALUES(?,?,?) ON CONFLICT(package_group_id) DO UPDATE SET global_enabled=excluded.global_enabled,updated_at=excluded.updated_at;")
            defer { sqlite3_finalize(update) }
            Self.bind(group, update, 1); sqlite3_bind_int(update, 2, enabled ? 1 : 0); sqlite3_bind_double(update, 3, Date().timeIntervalSince1970)
            try Self.step(handle, update); try Self.exec(handle, "COMMIT;")
        } catch { try? Self.exec(handle, "ROLLBACK;"); throw error }
    }

    public func setApplicationPluginEnabled(_ enabled: Bool?, pluginIdentifier: String, bundleIdentifier: String) async throws {
        let db = try requireDB()
        let normalizedBundle = bundleIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedBundle.isEmpty else { throw InjectionConfigurationError.applicationNotFound(bundleIdentifier) }
        try Self.begin(db)
        do {
            let exists = try Self.prepare(db, "SELECT 1 FROM inventory_plugins WHERE plugin_id=?;")
            Self.bind(pluginIdentifier, exists, 1)
            let pluginExists = sqlite3_step(exists) == SQLITE_ROW
            sqlite3_finalize(exists)
            guard pluginExists else { throw InjectionConfigurationError.pluginNotFound(pluginIdentifier) }

            // Keep APP overrides independently persistent even if the APP is temporarily
            // absent from the current inventory or the association is added later. The
            // compiler still intersects overrides with the native/extended association set,
            // so an orphan override can never widen a Filter allowlist.

            if let enabled {
                let statement = try Self.prepare(db, "INSERT INTO application_plugin_settings(plugin_id,bundle_id,enabled,updated_at) VALUES(?,?,?,?) ON CONFLICT(plugin_id,bundle_id) DO UPDATE SET enabled=excluded.enabled,updated_at=excluded.updated_at;")
                Self.bind(pluginIdentifier, statement, 1); Self.bind(normalizedBundle, statement, 2)
                sqlite3_bind_int(statement, 3, enabled ? 1 : 0); sqlite3_bind_double(statement, 4, Date().timeIntervalSince1970)
                try Self.step(db, statement); sqlite3_finalize(statement)
            } else {
                let statement = try Self.prepare(db, "DELETE FROM application_plugin_settings WHERE plugin_id=? AND bundle_id=?;")
                Self.bind(pluginIdentifier, statement, 1); Self.bind(normalizedBundle, statement, 2)
                try Self.step(db, statement); sqlite3_finalize(statement)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func replaceExtendedAssociations(_ bundleIdentifiers: Set<String>, pluginIdentifier: String) async throws {
        let db = try requireDB(); try Self.begin(db)
        do {
            let exists = try Self.prepare(db, "SELECT 1 FROM inventory_plugins WHERE plugin_id=?;"); defer { sqlite3_finalize(exists) }
            Self.bind(pluginIdentifier, exists, 1); guard sqlite3_step(exists) == SQLITE_ROW else { throw InjectionConfigurationError.pluginNotFound(pluginIdentifier) }
            let nativeQuery = try Self.prepare(db, "SELECT bundle_id FROM inventory_plugin_relations WHERE plugin_id=? AND relation_kind='native';")
            Self.bind(pluginIdentifier, nativeQuery, 1); var native = Set<String>()
            while sqlite3_step(nativeQuery) == SQLITE_ROW { if let value = Self.text(nativeQuery, 0) { native.insert(value.lowercased()) } }
            sqlite3_finalize(nativeQuery)
            let delete = try Self.prepare(db, "DELETE FROM inventory_plugin_relations WHERE plugin_id=? AND relation_kind='extended';")
            Self.bind(pluginIdentifier, delete, 1); try Self.step(db, delete); sqlite3_finalize(delete)
            for value in bundleIdentifiers {
                let normalized = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard !normalized.isEmpty, !native.contains(normalized) else { continue }
                let insert = try Self.prepare(db, "INSERT INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind) VALUES(?,?,'extended');")
                Self.bind(pluginIdentifier, insert, 1); Self.bind(normalized, insert, 2); try Self.step(db, insert); sqlite3_finalize(insert)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func managedPackages() async throws -> [ManagedPackageRecord] {
        let db = try requireDB()
        let sql = "SELECT managed_package_id,display_name,version,architecture,description,author,maintainer,homepage,icon_path,original_file_name,original_input_sha256,input_format,manifest_id,receipt_id,state,installed_at,updated_at FROM managed_packages ORDER BY display_name COLLATE NOCASE;"
        let statement = try Self.prepare(db, sql); defer { sqlite3_finalize(statement) }
        var result: [ManagedPackageRecord] = []
        while true {
            let rc = sqlite3_step(statement); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            let id = Self.text(statement, 0) ?? ""
            let links = try Self.prepare(db, "SELECT plugin_id FROM managed_package_plugins WHERE managed_package_id=? ORDER BY plugin_id;")
            defer { sqlite3_finalize(links) }; Self.bind(id, links, 1); var pluginIDs: [String] = []
            while sqlite3_step(links) == SQLITE_ROW { if let value = Self.text(links, 0) { pluginIDs.append(value) } }
            result.append(ManagedPackageRecord(managedPackageIdentifier: id, displayName: Self.text(statement, 1) ?? "",
                version: Self.text(statement, 2), architecture: Self.text(statement, 3), description: Self.text(statement, 4),
                author: Self.text(statement, 5), maintainer: Self.text(statement, 6), homepage: Self.text(statement, 7), iconPath: Self.text(statement, 8),
                originalFileName: Self.text(statement, 9), originalInputSHA256: Self.text(statement, 10),
                inputFormat: ManagedPackageInputFormat(rawValue: Self.text(statement, 11) ?? "dylib") ?? .dylib,
                manifestIdentifier: Self.text(statement, 12) ?? "", receiptIdentifier: Self.text(statement, 13) ?? "",
                pluginIdentifiers: pluginIDs, pluginIdentityDescriptors: managedPackageProjectionOnly ? [] : try loadManagedPluginIdentityDescriptors(db, packageIdentifier: id),
                state: ManagedPackageInventoryState(rawValue: Self.text(statement, 14) ?? "installed") ?? .needsReconciliation,
                installedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 15)), updatedAt: Date(timeIntervalSince1970: sqlite3_column_double(statement, 16))))
        }
        return result
    }

    /// Reconstructs the persisted E8 Manifest facts for recovery verification. The creation
    /// timestamp is not an ownership fact and is intentionally not synthesized as evidence.
    public func managedManifest(packageIdentifier: String) async throws -> ManagedPackageManifest? {
        guard !managedPackageProjectionOnly else { return nil }
        let db = try requireDB()
        let packageQuery = try Self.prepare(db, "SELECT manifest_id,input_format,original_file_name,original_input_sha256 FROM managed_packages WHERE managed_package_id=? LIMIT 1;")
        defer { sqlite3_finalize(packageQuery) }; Self.bind(packageIdentifier, packageQuery, 1)
        guard sqlite3_step(packageQuery) == SQLITE_ROW else { return nil }
        guard let manifestID = Self.text(packageQuery, 0),
              let inputFormat = ManagedPackageInputFormat(rawValue: Self.text(packageQuery, 1) ?? "") else { return nil }
        let originalFileName = Self.text(packageQuery, 2)
        let originalSHA256 = Self.text(packageQuery, 3)
        let pluginsQuery = try Self.prepare(db, "SELECT plugin_id FROM managed_package_plugins WHERE managed_package_id=? ORDER BY plugin_id;")
        defer { sqlite3_finalize(pluginsQuery) }; Self.bind(packageIdentifier, pluginsQuery, 1)
        var pluginIDs: [String] = []
        while sqlite3_step(pluginsQuery) == SQLITE_ROW { if let id = Self.text(pluginsQuery, 0) { pluginIDs.append(id) } }
        let componentsQuery = try Self.prepare(db, "SELECT plugin_id,source_relative_path,destination_path,component_kind,sha256 FROM managed_package_components WHERE managed_package_id=? ORDER BY destination_path;")
        defer { sqlite3_finalize(componentsQuery) }; Self.bind(packageIdentifier, componentsQuery, 1)
        var components: [ManagedPackageManifestComponent] = []
        while sqlite3_step(componentsQuery) == SQLITE_ROW {
            guard let pluginID = Self.text(componentsQuery, 0), let source = Self.text(componentsQuery, 1),
                  let destination = Self.text(componentsQuery, 2), let kind = Self.text(componentsQuery, 3),
                  let digest = Self.text(componentsQuery, 4) else { return nil }
            components.append(ManagedPackageManifestComponent(pluginIdentifier: pluginID, sourceRelativePath: source,
                destinationPath: destination, componentKind: kind, sha256: digest))
        }
        let relationsQuery = try Self.prepare(db, "SELECT bundle_id FROM managed_package_associated_bundles WHERE managed_package_id=? ORDER BY bundle_id;")
        defer { sqlite3_finalize(relationsQuery) }; Self.bind(packageIdentifier, relationsQuery, 1)
        var bundleIDs: [String] = []
        while sqlite3_step(relationsQuery) == SQLITE_ROW { if let id = Self.text(relationsQuery, 0) { bundleIDs.append(id) } }
        guard !components.isEmpty, !pluginIDs.isEmpty else { return nil }
        return ManagedPackageManifest(manifestIdentifier: manifestID, managedPackageIdentifier: packageIdentifier,
            inputFormat: inputFormat, originalFileName: originalFileName, originalInputSHA256: originalSHA256,
            pluginIdentifiers: pluginIDs, associatedBundleIdentifiers: bundleIDs, components: components,
            pluginIdentityDescriptors: try loadManagedPluginIdentityDescriptors(db, packageIdentifier: packageIdentifier), createdAt: .distantPast)
    }

    public func managedInstallReceipt(packageIdentifier: String) async throws -> ManagedInstallReceipt? {
        guard !managedPackageProjectionOnly else { return nil }
        let db = try requireDB()
        let query = try Self.prepare(db, "SELECT r.receipt_id,r.manifest_id,r.transaction_id,r.installed_at,r.deployment_verified,r.deployment_receipt,r.identity_snapshot_sha256 FROM managed_install_receipts r JOIN managed_packages p ON p.managed_package_id=r.managed_package_id WHERE p.managed_package_id=? LIMIT 1;")
        defer { sqlite3_finalize(query) }; Self.bind(packageIdentifier, query, 1)
        guard sqlite3_step(query) == SQLITE_ROW else { return nil }
        let receiptID = Self.text(query, 0) ?? ""
        let artifactsQuery = try Self.prepare(db, "SELECT destination_path,sha256 FROM managed_install_receipt_artifacts WHERE receipt_id=?;")
        defer { sqlite3_finalize(artifactsQuery) }; Self.bind(receiptID, artifactsQuery, 1)
        var hashes: [String: String] = [:]
        while sqlite3_step(artifactsQuery) == SQLITE_ROW {
            if let path = Self.text(artifactsQuery, 0), let digest = Self.text(artifactsQuery, 1) { hashes[path] = digest }
        }
        var deployment: E6DeploymentReceipt?
        if sqlite3_column_type(query, 5) != SQLITE_NULL, let bytes = sqlite3_column_blob(query, 5) {
            let count = Int(sqlite3_column_bytes(query, 5)); let data = Data(bytes: bytes, count: count)
            deployment = try JSONDecoder().decode(E6DeploymentReceipt.self, from: data)
        }
        return ManagedInstallReceipt(receiptIdentifier: receiptID, manifestIdentifier: Self.text(query, 1) ?? "",
            transactionIdentifier: Self.text(query, 2) ?? "", verifiedArtifactSHA256: hashes,
            installedAt: Date(timeIntervalSince1970: sqlite3_column_double(query, 3)),
            isDeploymentVerified: sqlite3_column_int(query, 4) == 1, deploymentReceipt: deployment,
            identitySnapshotSHA256: Self.text(query, 6))
    }

    /// Called only after E6 has successfully rolled back every receipt-owned file.
    public func removeManagedPackage(packageIdentifier: String) async throws {
        let db = try requireDB()
        let package = try Self.prepare(db, "SELECT 1 FROM managed_packages WHERE managed_package_id=? LIMIT 1;")
        Self.bind(packageIdentifier, package, 1); let exists = sqlite3_step(package) == SQLITE_ROW; sqlite3_finalize(package)
        guard exists else { throw ManagedPackageLifecycleStoreError.packageNotFound }
        let links = try Self.prepare(db, "SELECT plugin_id FROM managed_package_plugins WHERE managed_package_id=?;")
        Self.bind(packageIdentifier, links, 1); var pluginIDs: [String] = []
        while sqlite3_step(links) == SQLITE_ROW { if let value = Self.text(links, 0) { pluginIDs.append(value) } }; sqlite3_finalize(links)
        try Self.begin(db)
        do {
            let removePackage = try Self.prepare(db, "DELETE FROM managed_packages WHERE managed_package_id=?;")
            Self.bind(packageIdentifier, removePackage, 1); try Self.step(db, removePackage); sqlite3_finalize(removePackage)
            for pluginID in pluginIDs {
                let remove = try Self.prepare(db, "DELETE FROM inventory_plugins WHERE plugin_id=? AND ownership='injectManager';")
                Self.bind(pluginID, remove, 1); try Self.step(db, remove); sqlite3_finalize(remove)
            }
            try Self.exec(db, "COMMIT;")
        } catch { try? Self.exec(db, "ROLLBACK;"); throw error }
    }

    public func applications() async throws -> [InventoryApplication] {
        let db = try requireDB(); let s = try Self.prepare(db, "SELECT bundle_id,display_name,version,build_version,bundle_path,is_system,is_verified,executable_name,executable_path,icon_path,icon_asset_name FROM inventory_applications ORDER BY display_name COLLATE NOCASE;")
        defer { sqlite3_finalize(s) }; var result: [InventoryApplication] = []
        while true { let rc = sqlite3_step(s); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            result.append(InventoryApplication(bundleIdentifier: Self.text(s, 0) ?? "", displayName: Self.text(s, 1) ?? "",
                version: Self.text(s, 2), buildVersion: Self.text(s, 3), bundlePath: Self.text(s, 4) ?? "",
                isSystemApplication: sqlite3_column_int(s, 5) != 0, isVerified: sqlite3_column_int(s, 6) != 0,
                executableName: Self.text(s, 7), executablePath: Self.text(s, 8),
                iconPath: Self.text(s, 9), iconAssetName: Self.text(s, 10)))
        }
        return result
    }

    public func plugins() async throws -> [InventoryPlugin] {
        let db = try requireDB(); let s = try Self.prepare(db, "SELECT plugin_id,display_name,package_id,version,architecture,package_status,ownership,package_kind,is_verified,author,maintainer,source_name,package_database_root FROM inventory_plugins ORDER BY display_name COLLATE NOCASE;")
        defer { sqlite3_finalize(s) }; var result: [InventoryPlugin] = []
        while true {
            let rc = sqlite3_step(s); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            let id = Self.text(s, 0) ?? ""
            let components = try loadComponents(db, pluginID: id)
            let relations = try loadRelations(db, pluginID: id)
            let managedQuery = try Self.prepare(db, "SELECT managed_package_id FROM managed_package_plugins WHERE plugin_id=? LIMIT 1;")
            defer { sqlite3_finalize(managedQuery) }; Self.bind(id, managedQuery, 1)
            let managedID = sqlite3_step(managedQuery) == SQLITE_ROW ? Self.text(managedQuery, 0) : nil
            result.append(InventoryPlugin(identifier: id, displayName: Self.text(s, 1) ?? "", packageIdentifier: Self.text(s, 2), managedPackageIdentifier: managedID,
                version: Self.text(s, 3), architecture: Self.text(s, 4), packageStatus: Self.text(s, 5),
                ownership: managedID != nil ? .injectManager : (InventoryOwnership(rawValue: Self.text(s, 6) ?? "unknown") ?? .unknown),
                packageKind: managedID != nil ? .managedPackage : (InventoryPackageKind(rawValue: Self.text(s, 7) ?? "unknown") ?? .unknown),
                components: components, associatedBundleIdentifiers: relations.native, isVerified: sqlite3_column_int(s, 8) != 0,
                author: Self.text(s, 9), maintainer: Self.text(s, 10), sourceName: Self.text(s, 11), packageDatabaseRoot: Self.text(s, 12),
                extendedAssociatedBundleIdentifiers: relations.extended))
        }
        return result
    }

    private func loadComponents(_ db: OpaquePointer, pluginID: String) throws -> [InventoryComponent] {
        let s = try Self.prepare(db, "SELECT component_name,component_kind,component_path FROM inventory_plugin_components WHERE plugin_id=? ORDER BY component_path;")
        defer { sqlite3_finalize(s) }; Self.bind(pluginID, s, 1); var result: [InventoryComponent] = []
        while true { let rc = sqlite3_step(s); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            result.append(InventoryComponent(name: Self.text(s, 0) ?? "", kind: Self.text(s, 1) ?? "", path: Self.text(s, 2) ?? ""))
        }; return result
    }
    private func loadRelations(_ db: OpaquePointer, pluginID: String) throws -> (native: [String], extended: [String]) {
        let s = try Self.prepare(db, "SELECT bundle_id,relation_kind FROM inventory_plugin_relations WHERE plugin_id=? ORDER BY relation_kind,bundle_id COLLATE NOCASE;")
        defer { sqlite3_finalize(s) }; Self.bind(pluginID, s, 1); var native: [String] = []; var extended: [String] = []
        while true {
            let rc = sqlite3_step(s); if rc == SQLITE_DONE { break }; guard rc == SQLITE_ROW else { throw Self.error(db) }
            guard let bundleID = Self.text(s, 0) else { continue }
            if Self.text(s, 1) == "extended" { extended.append(bundleID) } else { native.append(bundleID) }
        }
        return (native, extended)
    }
    /// Replace path-derived Unknown identities once the same on-disk component has
    /// an authoritative DPKG/Managed owner. User relations and per-app switches are
    /// carried to the stable package identity before the old row is removed.
    private func mergeSupersededUnknownPlugins(_ db: OpaquePointer, records: [InventoryPlugin]) throws {
        var migration: [String: String] = [:]
        var conflictedOldIDs = Set<String>()
        let candidates = try Self.prepare(db, """
            SELECT DISTINCT c.plugin_id
            FROM inventory_plugin_components c
            JOIN inventory_plugins p ON p.plugin_id = c.plugin_id
            WHERE c.component_path = ?
              AND c.plugin_id <> ?
              AND p.ownership = 'unknown'
              AND IFNULL(p.package_id, '') = '';
            """)
        defer { sqlite3_finalize(candidates) }

        for plugin in records where plugin.ownership != .unknown {
            for component in plugin.components {
                let canonical = URL(fileURLWithPath: component.path).standardizedFileURL.path
                var aliases = Set([canonical])
                if canonical.hasPrefix("/private/var/") {
                    aliases.insert("/var/" + canonical.dropFirst("/private/var/".count))
                } else if canonical.hasPrefix("/var/") {
                    aliases.insert("/private/var/" + canonical.dropFirst("/var/".count))
                }
                for path in aliases {
                    sqlite3_reset(candidates); sqlite3_clear_bindings(candidates)
                    Self.bind(path, candidates, 1); Self.bind(plugin.identifier, candidates, 2)
                    while sqlite3_step(candidates) == SQLITE_ROW {
                        guard let oldID = Self.text(candidates, 0) else { continue }
                        if conflictedOldIDs.contains(oldID) { continue }
                        if let existing = migration[oldID], existing != plugin.identifier {
                            migration.removeValue(forKey: oldID)
                            conflictedOldIDs.insert(oldID)
                        } else {
                            migration[oldID] = plugin.identifier
                        }
                    }
                }
            }
        }

        for (oldID, newID) in migration {
            let copyRelations = try Self.prepare(db, """
                INSERT OR IGNORE INTO inventory_plugin_relations(plugin_id,bundle_id,relation_kind)
                SELECT ?, bundle_id, 'extended'
                FROM inventory_plugin_relations
                WHERE plugin_id=? AND relation_kind='extended';
                """)
            defer { sqlite3_finalize(copyRelations) }
            Self.bind(newID, copyRelations, 1); Self.bind(oldID, copyRelations, 2)
            try Self.step(db, copyRelations)

            let copyAppSettings = try Self.prepare(db, """
                INSERT OR IGNORE INTO application_plugin_settings(plugin_id,bundle_id,enabled,updated_at)
                SELECT ?, bundle_id, enabled, updated_at
                FROM application_plugin_settings WHERE plugin_id=?;
                """)
            defer { sqlite3_finalize(copyAppSettings) }
            Self.bind(newID, copyAppSettings, 1); Self.bind(oldID, copyAppSettings, 2)
            try Self.step(db, copyAppSettings)

            let copyGlobalSetting = try Self.prepare(db, """
                INSERT OR IGNORE INTO plugin_injection_settings(plugin_id,global_enabled,updated_at)
                SELECT ?, global_enabled, updated_at
                FROM plugin_injection_settings WHERE plugin_id=?;
                """)
            defer { sqlite3_finalize(copyGlobalSetting) }
            Self.bind(newID, copyGlobalSetting, 1); Self.bind(oldID, copyGlobalSetting, 2)
            try Self.step(db, copyGlobalSetting)

            for table in ["inventory_plugin_components", "inventory_plugin_relations",
                          "inventory_plugin_associations", "application_plugin_settings",
                          "plugin_injection_settings"] {
                let delete = try Self.prepare(db, "DELETE FROM \(table) WHERE plugin_id=?;")
                defer { sqlite3_finalize(delete) }
                Self.bind(oldID, delete, 1); try Self.step(db, delete)
            }
            let deletePlugin = try Self.prepare(db, "DELETE FROM inventory_plugins WHERE plugin_id=? AND ownership='unknown';")
            defer { sqlite3_finalize(deletePlugin) }
            Self.bind(oldID, deletePlugin, 1); try Self.step(db, deletePlugin)
        }
    }

    /// Prunes inventory rows only when every code component has explicit ENOENT/ENOTDIR
    /// evidence and the identity is not Managed. This covers:
    /// 1. path-derived Unknown loose plugins without a package identity;
    /// 2. DPKG plugins whose package is authoritatively absent/config-only in E8.
    /// Permission, I/O, symlink-resolution failures and residual code files retain the row.
    private func deleteConfirmedMissingUninstalledCodePlugins(
        _ db: OpaquePointer,
        packageRemovalEvidenceAuthoritative: Bool
    ) throws {
        func absentPackagePredicate(_ pluginQualifier: String) -> String {
            let identityMatch = """
                d.package_id = \(pluginQualifier).package_id
                AND COALESCE(d.package_database_root, '') = COALESCE(\(pluginQualifier).package_database_root, '')
                AND (
                    COALESCE(\(pluginQualifier).architecture, '') = ''
                    OR COALESCE(d.architecture, '') = COALESCE(\(pluginQualifier).architecture, '')
                )
                """
            return """
            (
                EXISTS (
                    SELECT 1 FROM inventory_dpkg_packages d
                    WHERE \(identityMatch)
                      AND d.current_state IN ('not-installed', 'config-files')
                )
                OR NOT EXISTS (
                    SELECT 1 FROM inventory_dpkg_packages d
                    WHERE \(identityMatch)
                      AND d.current_state NOT IN ('not-installed', 'config-files')
                )
            )
            """
        }
        let query = try Self.prepare(db, """
            SELECT p.plugin_id, c.component_path
            FROM inventory_plugins p
            JOIN inventory_plugin_components c ON c.plugin_id = p.plugin_id
            WHERE c.component_kind IN ('Dylib', 'Framework', 'Bundle')
              AND NOT EXISTS (SELECT 1 FROM managed_package_plugins m WHERE m.plugin_id = p.plugin_id)
              AND (
                    (p.ownership = 'unknown' AND IFNULL(p.package_id, '') = '')
                 OR (p.ownership = 'packageManager'
                     AND IFNULL(p.package_id, '') <> ''
                     AND \(packageRemovalEvidenceAuthoritative ? absentPackagePredicate("p") : "0"))
              );
            """)
        defer { sqlite3_finalize(query) }

        var missingByPlugin: [String: Bool] = [:]
        while true {
            let rc = sqlite3_step(query)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { throw Self.error(db) }
            let pluginID = Self.text(query, 0) ?? ""
            let path = Self.text(query, 1) ?? ""
            guard !pluginID.isEmpty, !path.isEmpty else { continue }
            let isMissing = Self.isConfirmedAbsentCodeComponent(path)
            missingByPlugin[pluginID] = (missingByPlugin[pluginID] ?? true) && isMissing
        }

        for (pluginID, allCodeComponentsMissing) in missingByPlugin where allCodeComponentsMissing {
            for table in ["inventory_plugin_components", "inventory_plugin_relations",
                          "inventory_plugin_associations", "application_plugin_settings",
                          "plugin_injection_settings"] {
                let deleteChildren = try Self.prepare(db, "DELETE FROM \(table) WHERE plugin_id=?;")
                Self.bind(pluginID, deleteChildren, 1)
                try Self.step(db, deleteChildren)
                sqlite3_finalize(deleteChildren)
            }
            let deletePlugin = try Self.prepare(db, """
                DELETE FROM inventory_plugins
                WHERE plugin_id=?
                  AND NOT EXISTS (SELECT 1 FROM managed_package_plugins m WHERE m.plugin_id = inventory_plugins.plugin_id)
                  AND (
                        (ownership='unknown' AND IFNULL(package_id, '')='')
                     OR (ownership='packageManager'
                         AND IFNULL(package_id, '') <> ''
                         AND \(absentPackagePredicate("inventory_plugins")))
                  );
                """)
            Self.bind(pluginID, deletePlugin, 1)
            try Self.step(db, deletePlugin)
            sqlite3_finalize(deletePlugin)
        }
    }

    private static func isConfirmedAbsentCodeComponent(_ rawPath: String) -> Bool {
        let standardized = URL(fileURLWithPath: rawPath).standardizedFileURL.path
        var candidates = [DurablePOSIXFile.canonicalSystemPath(standardized)]
        #if canImport(Darwin)
        let isBootstrapRelative = standardized == "/usr" || standardized.hasPrefix("/usr/")
            || standardized == "/Library" || standardized.hasPrefix("/Library/")
        if isBootstrapRelative,
           let mapped = RuntimeJailbreakBridge.rootHidePhysicalPath(for: standardized) {
            let resolved = URL(fileURLWithPath: mapped).standardizedFileURL.path
            if !resolved.isEmpty, resolved != candidates[0] { candidates.append(resolved) }
        }
        #endif
        return candidates.allSatisfy { path in
            var status = stat()
            if lstat(path, &status) == 0 { return false }
            return errno == ENOENT || errno == ENOTDIR
        }
    }

    private func deleteStalePlugins(_ db: OpaquePointer, currentIdentifiers: Set<String>) throws {
        let stale = try Self.prepare(db, "SELECT plugin_id FROM inventory_plugins;")
        defer { sqlite3_finalize(stale) }
        var identifiers: [String] = []
        while sqlite3_step(stale) == SQLITE_ROW { if let id = Self.text(stale, 0), !currentIdentifiers.contains(id) { identifiers.append(id) } }
        for id in identifiers {
            let managed = try Self.prepare(db, "SELECT 1 FROM managed_package_plugins WHERE plugin_id=? LIMIT 1;")
            Self.bind(id, managed, 1); let isManaged = sqlite3_step(managed) == SQLITE_ROW; sqlite3_finalize(managed)
            if isManaged { continue }
            let remove = try Self.prepare(db, "DELETE FROM inventory_plugins WHERE plugin_id=?;")
            Self.bind(id, remove, 1); try Self.step(db, remove); sqlite3_finalize(remove)
        }
    }

    private func recordScan(_ db: OpaquePointer, metadata: InventoryScanMetadata, kind: String) throws {
        let s = try Self.prepare(db, "INSERT OR REPLACE INTO inventory_scans(scan_id,inventory_type,scanned_at,source,is_authoritative,is_complete) VALUES(?,?,?,?,?,?);")
        defer { sqlite3_finalize(s) }; Self.bind(metadata.scanID, s, 1); Self.bind(kind, s, 2)
        sqlite3_bind_double(s, 3, metadata.scannedAt.timeIntervalSince1970); Self.bind(metadata.source, s, 4)
        sqlite3_bind_int(s, 5, metadata.isAuthoritative ? 1 : 0); sqlite3_bind_int(s, 6, metadata.isComplete ? 1 : 0); try Self.step(db, s)
        let warning = try Self.prepare(db, "INSERT INTO inventory_scan_warnings(scan_id,warning_index,message) VALUES(?,?,?);")
        defer { sqlite3_finalize(warning) }
        for (index, message) in metadata.warnings.enumerated() {
            sqlite3_reset(warning); sqlite3_clear_bindings(warning); Self.bind(metadata.scanID, warning, 1)
            sqlite3_bind_int(warning, 2, Int32(index)); Self.bind(message, warning, 3); try Self.step(db, warning)
        }
    }
    private static func ensureColumn(_ db: OpaquePointer, table: String, column: String, declaration: String) throws {
        let statement = try prepare(db, "PRAGMA table_info(\(table));")
        defer { sqlite3_finalize(statement) }
        var exists = false
        while sqlite3_step(statement) == SQLITE_ROW {
            if text(statement, 1)?.caseInsensitiveCompare(column) == .orderedSame { exists = true; break }
        }
        if !exists { try exec(db, "ALTER TABLE \(table) ADD COLUMN \(column) \(declaration);") }
    }
    private static func collectTextColumn(_ db: OpaquePointer, sql: String, column: Int32 = 0) throws -> [String] {
        let statement = try prepare(db, sql); defer { sqlite3_finalize(statement) }
        var values: [String] = []
        while true { let rc = sqlite3_step(statement); if rc == SQLITE_DONE { return values }; guard rc == SQLITE_ROW else { throw error(db) }; values.append(text(statement, column) ?? "") }
    }

    private func requireDB() throws -> OpaquePointer { guard let db else { throw SQLiteInventoryRepositoryError.closed }; return db }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)
    private static func bind(_ value: String?, _ statement: OpaquePointer, _ index: Int32) {
        guard let value else { sqlite3_bind_null(statement, index); return }
        _ = value.withCString { sqlite3_bind_text(statement, index, $0, -1, transient) }
    }
    private static func text(_ statement: OpaquePointer, _ column: Int32) -> String? { guard let value = sqlite3_column_text(statement, column) else { return nil }; return String(cString: value) }
    private static func prepare(_ db: OpaquePointer, _ sql: String) throws -> OpaquePointer { var s: OpaquePointer?; guard sqlite3_prepare_v2(db, sql, -1, &s, nil) == SQLITE_OK, let s else { throw error(db) }; return s }
    private static func step(_ db: OpaquePointer, _ statement: OpaquePointer) throws { guard sqlite3_step(statement) == SQLITE_DONE else { throw error(db) } }
    private static func exec(_ db: OpaquePointer, _ sql: String) throws { var message: UnsafeMutablePointer<CChar>?; guard sqlite3_exec(db, sql, nil, nil, &message) == SQLITE_OK else { let detail = message.map { String(cString: $0) } ?? String(cString: sqlite3_errmsg(db)); sqlite3_free(message); throw SQLiteInventoryRepositoryError.sql(detail) } }
    private static func begin(_ db: OpaquePointer) throws { try exec(db, "BEGIN IMMEDIATE;") }
    private static func error(_ db: OpaquePointer) -> SQLiteInventoryRepositoryError { .sql(String(cString: sqlite3_errmsg(db))) }
}
public struct SQLiteInventoryIntegrityReport: Sendable, Equatable {
    public let integrityMessages: [String]
    public let foreignKeyViolations: [String]
    public var isHealthy: Bool { integrityMessages == ["ok"] && foreignKeyViolations.isEmpty }
}

public enum SQLiteInventoryRepositoryError: Error { case open(String), sql(String), closed }


extension SQLiteInventoryRepository: E8ManagedPackageProjectionStore {
    public func reconcileManagedPackageProjection(candidates: [E8ManagedPackageProjectionCandidate],
        invalidPackageIdentifiers: Set<String>, authoritativePackageIdentifiers: Set<String>) async throws {
        let projected = try await managedPackages()
        let projectedByID = Dictionary(uniqueKeysWithValues: projected.map { ($0.managedPackageIdentifier, $0) })
        for identifier in invalidPackageIdentifiers {
            if projectedByID[identifier] != nil {
                try await updateManagedPackageProjectionState(packageIdentifier: identifier, state: .needsReconciliation)
            }
        }
        for candidate in candidates {
            let record = candidate.record
            if let current = projectedByID[record.managedPackageIdentifier] {
                if current.receiptIdentifier != candidate.receipt.receiptIdentifier ||
                   current.manifestIdentifier != candidate.manifest.manifestIdentifier {
                    try await replaceManagedPackage(record, manifest: candidate.manifest, receipt: candidate.receipt,
                        expectedPreviousReceiptIdentifier: current.receiptIdentifier)
                }
                if current.state != record.state {
                    try await updateManagedPackageProjectionState(packageIdentifier: record.managedPackageIdentifier,
                        state: record.state)
                }
            } else {
                try await registerInstalledManagedPackage(record, manifest: candidate.manifest, receipt: candidate.receipt)
            }
        }
        for current in projected where !authoritativePackageIdentifiers.contains(current.managedPackageIdentifier) {
            try await removeManagedPackage(packageIdentifier: current.managedPackageIdentifier)
        }
    }
}

