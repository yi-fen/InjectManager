#if canImport(SwiftUI)
import SwiftUI
import InjectManager

@main
enum InjectManagerEntry {
    static func main() {
        if Persona99WorkerEntrypoint.runIfRequested() { return }
        InjectManagerUIApp.main()
    }
}

struct InjectManagerUIApp: App {
    @State private var compositionRoot: ApplicationCompositionRoot?
    @State private var startupError: String?
    @State private var startupPhase = "正在检测越狱环境…"

    var body: some Scene {
        WindowGroup {
            Group {
                if let compositionRoot {
                    compositionRoot.makeRootView()
                } else if let startupError {
                    Text("InjectManager 初始化失败：\(startupError)")
                } else {
                    VStack(spacing: 14) {
                        ProgressView()
                        Text(startupPhase)
                            .font(.footnote)
                            .foregroundColor(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .padding(.horizontal, 32)
                }
            }
            .task { await bootstrapIfNeeded() }
        }
    }

    @MainActor
    private func bootstrapIfNeeded() async {
        guard compositionRoot == nil, startupError == nil else { return }
        do {
            let phaseUpdate: @Sendable (String) -> Void = { phase in
                Task { @MainActor in startupPhase = phase }
            }
            let support = try InjectManagerApplicationDirectories.storageDirectoryURL(create: true)
            compositionRoot = try await ApplicationCompositionRoot.makeForCurrentEnvironment(
                databaseURL: support.appendingPathComponent("injectmanager.sqlite3"),
                phase: phaseUpdate
            )
        } catch { startupError = error.localizedDescription }
    }
}
#endif
