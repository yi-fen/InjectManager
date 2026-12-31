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

    var body: some Scene {
        WindowGroup {
            Group {
                if let compositionRoot {
                    compositionRoot.makeRootView()
                } else if let startupError {
                    Text("InjectManager 初始化失败：\(startupError)")
                } else {
                    ProgressView("正在检测注入环境…")
                }
            }
            .task { await bootstrapIfNeeded() }
        }
    }

    @MainActor
    private func bootstrapIfNeeded() async {
        guard compositionRoot == nil, startupError == nil else { return }
        do {
            let support = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
                .appendingPathComponent("InjectManager", isDirectory: true)
            compositionRoot = try await ApplicationCompositionRoot.makeForCurrentEnvironment(
                databaseURL: support.appendingPathComponent("injectmanager.sqlite3"))
        } catch { startupError = error.localizedDescription }
    }
}
#endif
