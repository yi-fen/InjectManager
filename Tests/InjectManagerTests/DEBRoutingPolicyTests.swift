import XCTest
@testable import InjectManager

final class DEBRoutingPolicyTests: XCTestCase {
    private let policy = DEBRoutingPolicy()
    private func environment(_ kind: DeviceEnvironmentKind, conflict: Bool = false) -> DeviceEnvironmentSnapshot {
        .init(environment: kind, jailbreakRoot: "/var/jb", osVersion: "17.0", architecture: "arm64",
              evidence: [], hasConflict: conflict)
    }
    private func evidence(_ integrity: DEBIntegrityState, _ type: E1PackageBusinessType,
                          layout: DEBPackageLayout = .rootless) -> DEBInspectionEvidence {
        let base = DEBInspectionEvidence(integrity: integrity, layout: layout,
              packageIdentifier: "com.example.test", version: "1.0",
              hasControlArchive: integrity == .complete, hasPayloadArchive: true,
              payloadPaths: ["var/jb/Library/MobileSubstrate/DynamicLibraries/Test.dylib"],
              provenance: .init(sourceSHA256: String(repeating: "a", count: 64), sourceByteCount: 128,
                  sourceStandardizedPath: "/staged/test.deb", validator: "InjectManager.DEBIntegrityInspector"),
              businessType: type)
        return DEBInspectionEvidence(integrity: base.integrity, layout: base.layout,
              packageIdentifier: base.packageIdentifier, version: base.version, hasControlArchive: base.hasControlArchive,
              hasPayloadArchive: base.hasPayloadArchive, payloadPaths: base.payloadPaths,
              provenance: base.provenance, evidenceDigest: base.calculatedEvidenceDigest, businessType: type)
    }
    private var eligible: ManagedPackageAdmissionEvidence {
        .init(pluginIdentityConfirmed: true, payloadReadable: true, componentManifestComplete: true,
              deploymentPathsSupported: true, noDPKGFileOwnershipConflict: true,
              lifecycleAndRollbackSupported: true, packageLevelPluginOnlyConfirmed: true)
    }

    func testCompleteCompatibleSoftwareAndPluginAlwaysUseDPKG() {
        for type in [E1PackageBusinessType.software, .plugin] {
            let decision = policy.decide(jobIdentifier: "job", evidence: evidence(.complete, type),
                device: environment(.rootless), settings: .init())
            XCTAssertEqual(decision.action, .installOriginalWithDPKG)
            XCTAssertEqual(decision.installationOwner, .dpkgPackage)
        }
    }

    func testCompleteMismatchRequiresE2AndSuccessfulConversionStillTargetsDPKG() {
        let decision = policy.decide(jobIdentifier: "job", evidence: evidence(.complete, .plugin),
            device: environment(.rootHide), settings: .init())
        XCTAssertEqual(decision.action, .convertWholeDEBWithE2)
        XCTAssertEqual(decision.installationOwner, .dpkgPackage)
        XCTAssertTrue(decision.conversionRequired)
        let original = evidence(.complete, .plugin)
        let convertedBase = DEBInspectionEvidence(integrity: .complete, layout: .rootHide,
            packageIdentifier: original.packageIdentifier, version: original.version, hasControlArchive: true,
            hasPayloadArchive: true, payloadPaths: ["var/jb/usr/lib/Test.dylib"],
            provenance: .init(sourceSHA256: String(repeating: "b", count: 64), sourceByteCount: 128,
                sourceStandardizedPath: "/staged/converted.deb", validator: "InjectManager.DEBIntegrityInspector"), businessType: .plugin)
        let converted = DEBInspectionEvidence(integrity: convertedBase.integrity, layout: convertedBase.layout,
            packageIdentifier: convertedBase.packageIdentifier, version: convertedBase.version,
            hasControlArchive: true, hasPayloadArchive: true, payloadPaths: convertedBase.payloadPaths,
            provenance: convertedBase.provenance, evidenceDigest: convertedBase.calculatedEvidenceDigest, businessType: .plugin)
        let accepted = policy.decide(jobIdentifier: "job", evidence: original, device: environment(.rootHide),
            settings: .init(), conversionOutcome: .validatedSuccess, convertedEvidence: converted)
        XCTAssertEqual(accepted.action, .installConvertedDEBWithDPKG)
    }

    func testCompleteSoftwareConversionFailureUsesOnlyPatcherToggle() {
        let ev = evidence(.complete, .software)
        let enabled = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootHide),
            settings: .init(completeSoftwareConversionFailureToRootHidePatcher: true), conversionOutcome: .definitiveFailure)
        XCTAssertEqual(enabled.action, .handoffOriginalToRootHidePatcher)
        XCTAssertEqual(enabled.installationOwner, .dpkgPackage)
        let disabled = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootHide),
            settings: .init(completeSoftwareConversionFailureToRootHidePatcher: false), conversionOutcome: .definitiveFailure)
        XCTAssertEqual(disabled.action, .stop)
    }

    func testCompletePluginConversionFailureRequiresManagedAdmissionAndReceiptRemainsFutureE6E8Work() {
        let ev = evidence(.complete, .plugin)
        let pending = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootHide), settings: .init(), conversionOutcome: .definitiveFailure)
        XCTAssertEqual(pending.action, .managedPackageAdmissionRequired)
        XCTAssertEqual(pending.installationOwner, .unassigned)
        let approved = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootHide), settings: .init(), conversionOutcome: .definitiveFailure, managedAdmission: eligible)
        XCTAssertEqual(approved.action, .managedPackageInstallCandidate)
        XCTAssertEqual(approved.installationOwner, .unassigned, "ownership is not assigned until E6 receipt and E8 registration")
        let denied = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootHide), settings: .init(), conversionOutcome: .definitiveFailure,
            managedAdmission: .init(pluginIdentityConfirmed: true, payloadReadable: true, componentManifestComplete: true,
                deploymentPathsSupported: true, noDPKGFileOwnershipConflict: false,
                lifecycleAndRollbackSupported: true, packageLevelPluginOnlyConfirmed: true))
        XCTAssertEqual(denied.action, .stop)
    }

    func testOnlyDefinitiveFailureCanEnterCompletePluginManagedFallback() {
        let ev = evidence(.complete, .plugin)
        let nonFailureOutcomes: [DEBConversionRouteOutcome] = [
            .notAttempted, .unsupported, .executionUnavailable,
            .outputRejectedByIntegrity, .timeout, .cancelled, .crashed, .indeterminate
        ]
        for outcome in nonFailureOutcomes {
            let decision = policy.decide(jobIdentifier: "job", evidence: ev,
                device: environment(.rootHide), settings: .init(), conversionOutcome: outcome,
                managedAdmission: eligible)
            XCTAssertNotEqual(decision.action, .managedPackageAdmissionRequired,
                              "\(outcome) must not enter Managed admission")
            XCTAssertNotEqual(decision.action, .managedPackageInstallCandidate,
                              "\(outcome) must not authorize Managed installation")
        }
        let failure = policy.decide(jobIdentifier: "job", evidence: ev,
            device: environment(.rootHide), settings: .init(), conversionOutcome: .definitiveFailure,
            managedAdmission: eligible)
        XCTAssertEqual(failure.action, .managedPackageInstallCandidate)
    }

    func testCompletePluginFallbackReadsOnlyItsOwnSetting() {
        let ev = evidence(.complete, .plugin)
        let settings = DEBInstallationPolicySettings(
            completeSoftwareConversionFailureToRootHidePatcher: false,
            completePluginConversionFailureToManaged: true,
            unknownDEBToDPKG: false,
            incompletePluginDEBToManaged: false,
            incompleteSoftwareDEBToDPKG: false)
        let enabled = policy.decide(jobIdentifier: "job", evidence: ev,
            device: environment(.rootHide), settings: settings, conversionOutcome: .definitiveFailure,
            managedAdmission: eligible)
        XCTAssertEqual(enabled.action, .managedPackageInstallCandidate)

        let disabledSettings = DEBInstallationPolicySettings(
            completeSoftwareConversionFailureToRootHidePatcher: true,
            completePluginConversionFailureToManaged: false,
            unknownDEBToDPKG: true,
            incompletePluginDEBToManaged: true,
            incompleteSoftwareDEBToDPKG: true)
        let disabled = policy.decide(jobIdentifier: "job", evidence: ev,
            device: environment(.rootHide), settings: disabledSettings, conversionOutcome: .definitiveFailure,
            managedAdmission: eligible)
        XCTAssertEqual(disabled.action, .stop)
        XCTAssertEqual(disabled.reason, .completePluginConversionFailedManagedDisabled)
    }

    func testE2ExecutionOutcomeMappingPreservesNonFailureStates() {
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .convertedArtifactProduced), .validatedSuccess)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .definitiveFailure), .definitiveFailure)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .unsupported), .unsupported)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .executionUnavailable), .executionUnavailable)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .outputRejected), .outputRejectedByIntegrity)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .timeout), .timeout)
        XCTAssertEqual(DEBConversionRouteOutcome(e2Outcome: .cancelled), .cancelled)
    }

    func testUncertainConversionDoesNotTriggerFailureFallback() {
        let decision = policy.decide(jobIdentifier: "job", evidence: evidence(.complete, .software),
            device: environment(.rootHide), settings: .init(), conversionOutcome: .timeout)
        XCTAssertEqual(decision.action, .stop)
        XCTAssertEqual(decision.reason, .conversionTimedOut)
    }

    func testIncompletePluginAlwaysEntersManagedAdmissionRegardlessOfLegacyToggle() {
        let ev = evidence(.incompleteUsable, .plugin)
        let enabled = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootless), settings: .init())
        XCTAssertEqual(enabled.action, .managedPackageAdmissionRequired)
        XCTAssertEqual(enabled.installationOwner, .unassigned)
        let legacyDisabled = policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootless),
            settings: .init(incompletePluginDEBToManaged: false))
        XCTAssertEqual(legacyDisabled.action, .managedPackageAdmissionRequired)
        XCTAssertEqual(legacyDisabled.installationOwner, .unassigned)
    }

    func testIncompleteSoftwareNeverEntersPluginManagedOrDPKGCompleteDEBLane() {
        let ev = evidence(.incompleteUsable, .software)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootless), settings: .init()).action,
                       .stop)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: ev, device: environment(.rootless),
            settings: .init(incompleteSoftwareDEBToDPKG: true)).action, .stop)
    }

    func testUnknownBusinessTypeAlwaysRequiresReviewAndMixedNeverAutoRoutes() {
        let unknown = evidence(.complete, .unknown)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: unknown, device: environment(.rootless), settings: .init()).action,
                       .manualReview)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: unknown, device: environment(.rootless),
            settings: .init(unknownDEBToDPKG: true)).action, .manualReview)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: evidence(.complete, .mixed),
            device: environment(.rootless), settings: .init()).action, .manualReview)
    }

    func testUnsealedDEBEvidenceCannotSelectAnInstaller() {
        let unsealed = DEBInspectionEvidence(integrity: .incompleteUsable, layout: .rootless,
            packageIdentifier: "com.example.test", version: "1.0", hasPayloadArchive: true,
            businessType: .plugin)
        let decision = policy.decide(jobIdentifier: "job", evidence: unsealed,
            device: environment(.rootless), settings: .init())
        XCTAssertEqual(decision.action, .manualReview)
        XCTAssertEqual(decision.installationOwner, .unassigned)
    }

    func testInvalidUnresolvedAndEnvironmentConflictNeverChooseInstaller() {
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: evidence(.invalid, .plugin),
            device: environment(.rootless), settings: .init()).action, .stop)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: evidence(.requiresDeepValidation, .plugin),
            device: environment(.rootless), settings: .init()).action, .manualReview)
        XCTAssertEqual(policy.decide(jobIdentifier: "job", evidence: evidence(.complete, .plugin),
            device: environment(.rootless, conflict: true), settings: .init()).action, .manualReview)
    }
}
