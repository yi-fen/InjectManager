import XCTest
@testable import InjectManager

final class Build23CoreAndE6Tests: XCTestCase {
    func testBuild38SubcacheEntryDecoderUsesExplicitObservedProfile() throws {
        var data = Data(repeating: 0, count: 640)
        let uuid = UUID(uuidString: "12345678-1234-1234-1234-1234567890AB")!
        let bytes = withUnsafeBytes(of: uuid.uuid) { Array($0) }
        put32(520, at: 392, in: &data); put32(1, at: 396, in: &data)
        data.replaceSubrange(520..<536, with: bytes)
        put64(0x400000, at: 536, in: &data)
        data.replaceSubrange(544..<553, with: Array(".1.devo".utf8))
        let core = DefaultBinaryIntelligenceCore()
        let entries = try core.decodeSubcacheEntries(data)
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].uuid, uuid)
        XCTAssertEqual(entries[0].fileSuffix, ".1.devo")
        XCTAssertEqual(entries[0].cacheVMOffset, 0x400000)
    }

    func testBuild38SlideInfoV5AndChainAreDecodedAsEvidenceOnly() throws {
        var infoData = Data(repeating: 0, count: 22)
        put32(5, at: 0, in: &infoData); put32(4096, at: 4, in: &infoData)
        put32(1, at: 8, in: &infoData); put64(0x180000000, at: 12, in: &infoData)
        put16(8, at: 20, in: &infoData)
        let core = DefaultBinaryIntelligenceCore()
        let info = try core.decodeSlideInfo(infoData, fileOffset: 0, fileSize: UInt64(infoData.count))
        var page = Data(repeating: 0, count: 4096)
        put64(0x2000, at: 8, in: &page)
        let pointers = try core.resolveArm64ePage(info, pageIndex: 0,
            pageVMAddress: 0x180010000, pageBytes: page)
        XCTAssertEqual(pointers.count, 1)
        XCTAssertEqual(pointers[0].targetVMAddress, 0x180002000)
        XCTAssertFalse(pointers[0].authenticationSignatureVerified)
        XCTAssertEqual(page[8], 0) // decoder did not rewrite the source bytes
    }

    func testBuild38OwnershipRequiresUniqueMappingAndRawWordMatch() throws {
        let uuid = UUID()
        var bytes = Data(repeating: 0, count: 512)
        put64(0x2000, at: 0x100, in: &bytes)
        let member = CoreDyldCacheMemberEvidence(uuid: uuid, fileName: "dyld_shared_cache_arm64e",
            kind: .main, fileSize: UInt64(bytes.count), mappings: [
                .init(address: 0x1000, size: 0x80, fileOffset: 0x100, maxProtection: 3, initialProtection: 3),
                .init(address: 0x2000, size: 0x80, fileOffset: 0x180, maxProtection: 3, initialProtection: 3)
            ])
        let core = DefaultBinaryIntelligenceCore()
        let evidence = core.verifyPointerOwnership(slotVMAddress: 0x1000,
            rawValue: 0x2000, targetVMAddress: 0x2000, expectedSourceMemberUUID: uuid,
            members: [member], memberData: [uuid: bytes], expectedMemberSHA256: [uuid: SHA256Digest.hex(bytes)])
        XCTAssertEqual(evidence.status, .resolved)
        XCTAssertEqual(evidence.sourceOwner?.fileOffset, 0x100)
        XCTAssertEqual(evidence.targetOwner?.fileOffset, 0x180)
        let tampered = core.verifyPointerOwnership(slotVMAddress: 0x1000,
            rawValue: 0x3000, targetVMAddress: 0x2000, expectedSourceMemberUUID: uuid,
            members: [member], memberData: [uuid: bytes], expectedMemberSHA256: [uuid: SHA256Digest.hex(bytes)])
        XCTAssertEqual(tampered.status, .integrityRejected)

        let subUUID = UUID()
        let subcache = CoreDyldCacheMemberEvidence(uuid: subUUID, fileName: "dyld_shared_cache_arm64e.1.devo",
            kind: .subcache, fileSize: 128, mappings: [])
        let entries = [CoreDyldSubcacheEntryEvidence(uuid: subUUID, cacheVMOffset: 0x4000, fileSuffix: ".1.devo")]
        let audit = core.auditSubcacheSet(main: member, entries: entries,
            members: [member, subcache])
        XCTAssertTrue(audit.isComplete)
        XCTAssertEqual(audit.matchedSubcacheCount, 1)
    }

    #if !canImport(Darwin)
    func testPersona99AdapterFailsClosedOutsideDarwinInsteadOfSimulatingSuccess() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let artifacts = root.appendingPathComponent("artifacts", isDirectory: true)
        let destinations = root.appendingPathComponent("dest", isDirectory: true)
        let backups = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: artifacts, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destinations, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let artifact = artifacts.appendingPathComponent("payload.dylib")
        try Data("persona99-required".utf8).write(to: artifact)
        let digest = try SHA256Digest.fileHex(at: artifact).digest
        let operation = E6FileOperation(absoluteVerifiedDestination: destinations.appendingPathComponent("payload.dylib").path,
            artifactReference: artifact.path, expectedSHA256: digest, operationKind: .install)
        let plan = E6DeploymentPlan(jobID: .init("persona99-no-host-fallback"), packageIdentity: "com.example.plugin", operations: [operation])
        let adapter = Persona99E6SystemWriteAdapter(destinationRoots: [destinations], artifactRoots: [artifacts], backupRoot: backups)
        do {
            _ = try await adapter.execute(plan)
            XCTFail("Non-Darwin host must never simulate Persona99 success.")
        } catch {
            XCTAssertFalse(FileManager.default.fileExists(atPath: destinations.appendingPathComponent("payload.dylib").path))
        }
    }
    #endif


    func testPersona99AdapterRejectsSymlinkArtifactBeforeAnyMutation() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("im-p99-symlink-\(UUID().uuidString)", isDirectory: true)
        let artifacts = root.appendingPathComponent("artifacts", isDirectory: true)
        let destinations = root.appendingPathComponent("dest", isDirectory: true)
        let backups = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: artifacts, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destinations, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let external = root.appendingPathComponent("external-payload")
        try Data("untrusted-target".utf8).write(to: external)
        let symlink = artifacts.appendingPathComponent("payload.dylib")
        try FileManager.default.createSymbolicLink(atPath: symlink.path, withDestinationPath: external.path)
        let digest = try SHA256Digest.fileHex(at: external).digest
        let destination = destinations.appendingPathComponent("payload.dylib")
        let operation = E6FileOperation(absoluteVerifiedDestination: destination.path,
            artifactReference: symlink.path, expectedSHA256: digest, operationKind: .install)
        let plan = E6DeploymentPlan(jobID: .init("persona99-symlink-artifact"), packageIdentity: "com.example.plugin", operations: [operation])
        let adapter = Persona99E6SystemWriteAdapter(destinationRoots: [destinations], artifactRoots: [artifacts], backupRoot: backups)
        do {
            _ = try await adapter.execute(plan)
            XCTFail("A symlink artifact must be rejected before execution.")
        } catch {
            XCTAssertFalse(FileManager.default.fileExists(atPath: destination.path))
        }
    }

    func testBuild23TransactionalAdapterEmitsPerFileStartAndVerifiedCompletion() async throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let artifactRoot = root.appendingPathComponent("artifacts", isDirectory: true)
        let destinationRoot = root.appendingPathComponent("dest", isDirectory: true)
        let backupRoot = root.appendingPathComponent("backups", isDirectory: true)
        try FileManager.default.createDirectory(at: artifactRoot, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: destinationRoot, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let artifact = artifactRoot.appendingPathComponent("payload.dylib")
        try Data("build23-payload".utf8).write(to: artifact)
        let digest = try SHA256Digest.fileHex(at: artifact).digest
        let operation = E6FileOperation(absoluteVerifiedDestination: destinationRoot.appendingPathComponent("payload.dylib").path,
            artifactReference: artifact.path, expectedSHA256: digest, operationKind: .install)
        let plan = E6DeploymentPlan(jobID: .init("build23-progress"), packageIdentity: "com.example.plugin", operations: [operation])
        let adapter = TransactionalFileSystemE6Adapter(allowedDestinationRoots: [destinationRoot],
            allowedArtifactRoots: [artifactRoot], backupRoot: backupRoot)
        let recorder = Build23ProgressRecorder()
        let receipt = try await adapter.execute(plan) { event in await recorder.append(event.state) }
        let recordedEvents = await recorder.values()
        XCTAssertEqual(recordedEvents, [.started, .completed])
        XCTAssertEqual(receipt.completedOperationCount, 1)
        XCTAssertEqual(try SHA256Digest.fileHex(at: destinationRoot.appendingPathComponent("payload.dylib")).digest, digest)
    }

    private func put16(_ value: UInt16, at offset: Int, in data: inout Data) {
        for index in 0..<2 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }
    private func put32(_ value: UInt32, at offset: Int, in data: inout Data) {
        for index in 0..<4 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }
    private func put64(_ value: UInt64, at offset: Int, in data: inout Data) {
        for index in 0..<8 { data[offset + index] = UInt8((value >> (index * 8)) & 0xff) }
    }
}

private actor Build23ProgressRecorder {
    private var events: [E6FileOperationProgressState] = []
    func append(_ value: E6FileOperationProgressState) { events.append(value) }
    func values() -> [E6FileOperationProgressState] { events }
}
