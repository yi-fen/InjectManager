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
                    ProgressView("正在初始化数据库、越狱环境与恢复任务…")
                }
            }
            .task { await bootstrapIfNeeded() }
        }
    }

    @MainActor
    private func bootstrapIfNeeded() async {
        guard compositionRoot == nil, startupError == nil else { return }
        do {
            let support = try InjectManagerApplicationDirectories.applicationSupportURL(create: true)
                .appendingPathComponent("InjectManager", isDirectory: true)
            compositionRoot = try await ApplicationCompositionRoot.makeForCurrentEnvironment(
                databaseURL: support.appendingPathComponent("injectmanager.sqlite3"))
        } catch { startupError = error.localizedDescription }
    }
}
#endif
