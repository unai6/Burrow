import AppKit
import SwiftUI

@main
struct BurrowApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var model = AppModel()

    var body: some Scene {
        Window("Burrow", id: "main") {
            RootView()
                .environmentObject(model)
                .frame(minWidth: 860, minHeight: 540)
                .onAppear { delegate.model = model }
        }
        .defaultSize(width: 1180, height: 760)
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(after: .appSettings) {
                Button("Lock Burrow") { model.lock() }
                    .keyboardShortcut("l")
                    .disabled(model.locked)
            }
        }

        // Tunnels keep running with the window closed; this keeps them in reach.
        MenuBarExtra {
            MenuBarContent()
                .environmentObject(model)
        } label: {
            Image(systemName: "point.3.connected.trianglepath.dotted")
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    weak var model: AppModel?

    /// Closing the window keeps the tunnels running; quit with ⌘Q.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { model?.stopAll() }
    }
}

struct MenuBarContent: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        if model.settings.tunnels.isEmpty {
            Text("No tunnels yet")
        }
        ForEach(model.settings.tunnels) { tunnel in
            MenuBarTunnel(tunnel: tunnel, runner: model.runner(for: tunnel.id))
        }
        Divider()
        Button("Open Burrow") {
            openWindow(id: "main")
            NSApp.activate(ignoringOtherApps: true)
        }
        Button("Quit Burrow") { NSApp.terminate(nil) }
            .keyboardShortcut("q")
    }
}

private struct MenuBarTunnel: View {
    let tunnel: TunnelConfig
    @ObservedObject var runner: TunnelRunner

    var body: some View {
        Text("\(runner.online ? "●" : "○")  \(tunnel.name)\(runner.url.map { " — \($0)" } ?? "")")
    }
}
