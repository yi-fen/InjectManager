import XCTest
@testable import InjectManager

final class Build48APersona99ExecutionPolicyTests: XCTestCase {
    func testPersona99CommandExecutionHasBoundedTimeoutsAndOutputCapture() {
        XCTAssertEqual(Persona99CommandExecutionLimits.timeout(for: "dpkg"), 300)
        XCTAssertEqual(Persona99CommandExecutionLimits.timeout(for: "cp"), 30)
        XCTAssertEqual(Persona99CommandExecutionLimits.timeout(for: "mv"), 30)
        XCTAssertEqual(Persona99CommandExecutionLimits.timeout(for: "dpkg-deb"), 30)
        XCTAssertEqual(Persona99CommandExecutionLimits.maximumCapturedOutputBytes, 64 * 1024)
    }

    #if os(Linux)
    func testPersona99CommandCoreFailsClosedOutsideDarwin() {
        XCTAssertThrowsError(try Persona99ExecutionCore.executeCommand(name: "dpkg", executable: "/usr/bin/dpkg", arguments: ["--version"]))
    }
    #endif
}
