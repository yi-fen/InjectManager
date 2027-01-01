import Foundation
@testable import InjectManager

enum TestFixtures {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().appendingPathComponent("Fixtures", isDirectory: true)
    static func url(_ relativePath: String) -> URL { root.appendingPathComponent(relativePath) }
}

func makeE1PackageAnalysisService(binaryCore: any BinaryIntelligencePort,
                                  jobs: InstallJobOrchestrator? = nil) -> E1PackageAnalysisService {
    let gateway = BinaryIntelligenceRequestCoordinator(core: binaryCore)
    return E1PackageAnalysisService(binaryEvidenceProvider: gateway, dyldCacheGateway: gateway, jobs: jobs)
}
