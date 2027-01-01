import XCTest
@testable import InjectManager

final class Build107LocalDEBFallbackContractTests: XCTestCase {
    func testLocalCompletePluginDEBFallbackInputFormatRoundTrips() throws {
        let encoder = PropertyListEncoder()
        let decoder = PropertyListDecoder()
        // Property lists require a top-level container; encode the enum as a model field.
        let payload = InputFormatPayload(value: .completePluginDEBFallback)
        let encoded = try encoder.encode(payload)
        XCTAssertEqual(try decoder.decode(InputFormatPayload.self, from: encoded).value, .completePluginDEBFallback)
    }

    func testLocalCompletePluginFallbackIsDistinctFromRepositoryFallback() {
        XCTAssertNotEqual(ManagedPackageInputFormat.completePluginDEBFallback,
                          ManagedPackageInputFormat.convertedPluginDEBFallback)
        XCTAssertNotEqual(ManagedPackageInputFormat.completePluginDEBFallback,
                          ManagedPackageInputFormat.incompletePluginDEB)
    }
}

private struct InputFormatPayload: Codable {
    let value: ManagedPackageInputFormat
}
