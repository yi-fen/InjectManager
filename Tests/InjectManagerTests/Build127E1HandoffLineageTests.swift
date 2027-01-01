import XCTest
@testable import InjectManager

final class Build127E1HandoffLineageTests: XCTestCase {
    func testManagedPackageRecordRetainsE1BatchLineageAcrossCodableRoundTrip() throws {
        let record = ManagedPackageRecord(
            managedPackageIdentifier: "im.managed.build127",
            displayName: "Build127 Plugin",
            originalFileName: "plugin.zip",
            originalInputSHA256: String(repeating: "a", count: 64),
            sourceE1BatchIdentifier: "e1-batch-127",
            inputFormat: .pluginArchive,
            manifestIdentifier: "manifest-127",
            receiptIdentifier: "receipt-127",
            pluginIdentifiers: ["im.plugin.build127"])
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(ManagedPackageRecord.self, from: data)
        XCTAssertEqual(decoded.sourceE1BatchIdentifier, "e1-batch-127")
        XCTAssertEqual(decoded, record)
    }

    func testLegacyManagedPackageRecordWithoutE1LineageRemainsDecodable() throws {
        let legacy: [String: Any] = [
            "managedPackageIdentifier": "im.managed.legacy",
            "displayName": "Legacy Plugin",
            "inputFormat": "pluginArchive",
            "manifestIdentifier": "legacy-manifest",
            "receiptIdentifier": "legacy-receipt",
            "pluginIdentifiers": ["im.plugin.legacy"],
            "pluginIdentityDescriptors": [],
            "state": "installed",
            "installedAt": 0,
            "updatedAt": 0
        ]
        let data = try JSONSerialization.data(withJSONObject: legacy)
        let decoded = try JSONDecoder().decode(ManagedPackageRecord.self, from: data)
        XCTAssertNil(decoded.sourceE1BatchIdentifier)
    }
}
