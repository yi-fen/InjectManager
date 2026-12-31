import Foundation

/// Result of a consumer-owned recovery use case. `completed` means the owner-side use case
/// committed and verified its own result; all other states remain durable and unacknowledged.
public enum BusinessDataRecoveryOutcome: String, Codable, Sendable {
    case completed, blocked, superseded, failed
}

public struct BusinessDataRecoveryContext: Sendable {
    public let event: SharedBusinessDataInvalidation
    public let verification: BusinessDataDependencyVerification
    public let observedRecords: [SharedBusinessDataRecord]
    public let dependencySnapshots: [BusinessDataDependencyBinding]
    public var dependencySnapshot: BusinessDataDependencySnapshot {
        let record = observedRecords.first
        return BusinessDataDependencySnapshot(owner: event.sourceOwner, kind: event.sourceKind,
            entityID: event.sourceEntityID, revision: record?.revision,
            payloadSHA256: record?.payloadSHA256, schemaVersion: record?.schemaVersion)
    }
    public init(event: SharedBusinessDataInvalidation, verification: BusinessDataDependencyVerification,
                observedRecords: [SharedBusinessDataRecord],
                dependencySnapshots: [BusinessDataDependencyBinding] = []) {
        self.event = event; self.verification = verification; self.observedRecords = observedRecords
        self.dependencySnapshots = dependencySnapshots
    }
}

public protocol BusinessDataRecoveryExecuting: Sendable {
    func execute(_ context: BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome
}

/// Resolver maps a source invalidation to the affected target(s) and captures all current
/// published dependencies. It must return nil when identity/scope cannot be proven.
public protocol E3PluginRecoveryRequestResolving: Sendable {
    func resolve(_ context: BusinessDataRecoveryContext) async throws -> E3PluginAnalysisRecoveryRequest?
}
public protocol E4ApplicationRecoveryRequestResolving: Sendable {
    func resolve(_ context: BusinessDataRecoveryContext) async throws -> E4ApplicationAnalysisRecoveryRequest?
}
public protocol E5PlistRecoveryRequestResolving: Sendable {
    func resolve(_ context: BusinessDataRecoveryContext) async throws -> E5PlistValidationRecoveryRequest?
}

/// Dispatches typed E3/E4/E5 requests to the owner-side executor. Missing resolver or executor
/// is explicitly blocked; stale flags alone can never satisfy this contract.
public struct NineDomainRecoveryExecutionRegistry: BusinessDataRecoveryExecuting, Sendable {
    private let remainingDomainExecutors: BusinessDataRecoveryRegistry
    private let e3Resolver: (any E3PluginRecoveryRequestResolving)?
    private let e4Resolver: (any E4ApplicationRecoveryRequestResolving)?
    private let e5Resolver: (any E5PlistRecoveryRequestResolving)?
    private let e3Executor: (any E3PluginAnalysisRecoveryExecuting)?
    private let e4Executor: (any E4ApplicationAnalysisRecoveryExecuting)?
    private let e5Executor: (any E5PlistValidationRecoveryExecuting)?

    public init(remainingDomainExecutors: BusinessDataRecoveryRegistry,
                e3Resolver: (any E3PluginRecoveryRequestResolving)? = nil,
                e4Resolver: (any E4ApplicationRecoveryRequestResolving)? = nil,
                e5Resolver: (any E5PlistRecoveryRequestResolving)? = nil,
                e3Executor: (any E3PluginAnalysisRecoveryExecuting)? = nil,
                e4Executor: (any E4ApplicationAnalysisRecoveryExecuting)? = nil,
                e5Executor: (any E5PlistValidationRecoveryExecuting)? = nil) {
        self.remainingDomainExecutors = remainingDomainExecutors; self.e3Resolver = e3Resolver; self.e4Resolver = e4Resolver
        self.e5Resolver = e5Resolver; self.e3Executor = e3Executor; self.e4Executor = e4Executor
        self.e5Executor = e5Executor
    }

    public func execute(_ context: BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome {
        switch context.event.consumer {
        case .e3PluginAnalysis:
            guard let request = try await e3Resolver?.resolve(context), let e3Executor else { return .blocked }
            return try await e3Executor.reanalyze(request)
        case .e4ApplicationAnalysis:
            guard let request = try await e4Resolver?.resolve(context), let e4Executor else { return .blocked }
            return try await e4Executor.reanalyze(request)
        case .e5CompatibilityConfiguration:
            guard let request = try await e5Resolver?.resolve(context), let e5Executor else { return .blocked }
            return try await e5Executor.revalidate(request)
        default:
            return try await remainingDomainExecutors.execute(context)
        }
    }
}

/// Application registry dispatches only to the consumer's own use case. Missing handlers fail closed.
public struct BusinessDataRecoveryRegistry: BusinessDataRecoveryExecuting, Sendable {
    public typealias Handler = @Sendable (BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome
    private let handlers: [BusinessDataDomain: Handler]
    public init(handlers: [BusinessDataDomain: Handler]) { self.handlers = handlers }
    public func execute(_ context: BusinessDataRecoveryContext) async throws -> BusinessDataRecoveryOutcome {
        guard let handler = handlers[context.event.consumer] else { return .blocked }
        return try await handler(context)
    }
}
