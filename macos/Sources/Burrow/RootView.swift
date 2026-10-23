import SwiftUI

struct RootView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Group {
            if model.locked {
                LockView()
            } else {
                MainView()
            }
        }
        .alert("Burrow", isPresented: Binding(get: { model.alert != nil }, set: { if !$0 { model.alert = nil } })) {
            Button("OK", role: .cancel) {}
        } message: {
            Text(model.alert ?? "")
        }
    }
}

struct LockView: View {
    @EnvironmentObject private var model: AppModel
    @State private var asked = false

    var body: some View {
        VStack(spacing: 16) {
            if let icon = NSImage(named: "AppIcon") ?? NSApp.applicationIconImage {
                Image(nsImage: icon).resizable().frame(width: 96, height: 96)
            }
            Text("Burrow is locked").font(.title2.bold())
            Text("Unlock with Touch ID or your Mac's password. Running tunnels keep running while the app is locked.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 380)
            Button("Unlock") { Task { await model.unlock() } }
                .keyboardShortcut(.defaultAction)
                .controlSize(.large)
        }
        .padding(40)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .task {
            // Ask right away the first time the lock screen shows.
            guard !asked else { return }
            asked = true
            await model.unlock()
        }
    }
}

struct MainView: View {
    @EnvironmentObject private var model: AppModel
    @State private var editing: TunnelConfig?
    @State private var showingSettings = false

    var body: some View {
        NavigationSplitView {
            List(selection: $model.selection) {
                Section("Tunnels") {
                    ForEach(model.settings.tunnels) { tunnel in
                        TunnelRow(tunnel: tunnel, runner: model.runner(for: tunnel.id))
                            .tag(tunnel.id)
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                VStack(alignment: .leading, spacing: 8) {
                    Divider()
                    Button { showingSettings = true } label: {
                        HStack {
                            Circle().fill(model.configured ? .green : .orange).frame(width: 8, height: 8)
                            VStack(alignment: .leading) {
                                Text(model.configured ? model.settings.server : "No server yet").fontWeight(.medium)
                                Text(model.configured ? model.settings.user : "Set up your login").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                    HStack {
                        Button("Settings") { showingSettings = true }
                        Spacer()
                        Button("Lock") { model.lock() }.help("Lock (⌘L)")
                    }
                    .buttonStyle(.borderless)
                }
                .padding([.horizontal, .bottom], 12)
            }
            .navigationSplitViewColumnWidth(min: 220, ideal: 250)
            .toolbar {
                ToolbarItem {
                    Button { editing = TunnelConfig() } label: { Label("New tunnel", systemImage: "plus") }
                }
            }
        } detail: {
            if let tunnel = model.tunnel(model.selection) {
                TunnelDetailView(tunnel: tunnel, runner: model.runner(for: tunnel.id), onEdit: { editing = tunnel })
                    .id(tunnel.id)
            } else {
                EmptyState(onNew: { editing = TunnelConfig() }, onSettings: { showingSettings = true })
            }
        }
        .sheet(item: $editing) { tunnel in
            TunnelEditor(tunnel: tunnel, isNew: model.tunnel(tunnel.id) == nil)
        }
        .sheet(isPresented: $showingSettings) {
            SettingsView()
        }
        .onAppear {
            if !model.configured { showingSettings = true }
        }
    }
}

private struct TunnelRow: View {
    let tunnel: TunnelConfig
    @ObservedObject var runner: TunnelRunner

    var body: some View {
        HStack {
            Circle()
                .fill(runner.online ? Color.green : runner.running ? Color.orange : Color.secondary.opacity(0.4))
                .frame(width: 8, height: 8)
            VStack(alignment: .leading) {
                Text(tunnel.name)
                Text(tunnel.subdomain.isEmpty ? "random name" : tunnel.subdomain)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

private struct EmptyState: View {
    @EnvironmentObject private var model: AppModel
    let onNew: () -> Void
    let onSettings: () -> Void

    var body: some View {
        VStack(spacing: 12) {
            Text("Expose a local app").font(.title2.bold())
            Text("A tunnel gives a port on this Mac a public HTTPS address on your burrow server. Protect it with a password or IP rules before you share it.")
                .multilineTextAlignment(.center)
                .foregroundStyle(.secondary)
                .frame(maxWidth: 420)
            if model.configured {
                Button("New tunnel", action: onNew).controlSize(.large)
            } else {
                Button("Set up the server login", action: onSettings).controlSize(.large)
            }
        }
        .padding(40)
    }
}
