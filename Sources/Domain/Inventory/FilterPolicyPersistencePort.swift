import Foundation

public protocol FilterPolicyPersistence: Sendable {
    func filterPolicyBaseline(path: String) async throws -> FilterPolicyBaseline?
    func saveFilterPolicyBaselineIfAbsent(_ baseline: FilterPolicyBaseline) async throws -> FilterPolicyBaseline
    func markFilterPolicyPending(pluginIdentifiers: [String], generation: String) async throws
    func markFilterPolicyApplied(pluginIdentifiers: [String], generation: String, receipt: Data) async throws
    func recordFilterPolicyFailure(pluginIdentifiers: [String], generation: String, message: String) async throws
    func pendingFilterPolicyPluginIdentifiers() async throws -> [String]
}
