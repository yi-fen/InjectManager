import XCTest
@testable import InjectManager

final class Build48AP0Persona99WorkerProtocolTests: XCTestCase {
    func testNormalApplicationArgumentsDoNotEnterWorkerMode() {
        XCTAssertFalse(Persona99WorkerEntrypoint.runIfRequested(arguments: ["InjectManager"]))
        XCTAssertFalse(Persona99WorkerEntrypoint.runIfRequested(arguments: ["InjectManager", "--ordinary-argument", "value"]))
    }

    func testWorkerResponseRoundTripsAsStableProtocolValue() throws {
        let value = Persona99WorkerResponse(ok: true, message: nil, exists: true,
                                            isDirectory: false, isSymbolicLink: false)
        let data = try JSONEncoder().encode(value)
        let decoded = try JSONDecoder().decode(Persona99WorkerResponse.self, from: data)
        XCTAssertTrue(decoded.ok)
        XCTAssertTrue(decoded.exists)
        XCTAssertFalse(decoded.isDirectory)
        XCTAssertFalse(decoded.isSymbolicLink)
        XCTAssertNil(decoded.message)
    }
}
