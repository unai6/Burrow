import SwiftUI

struct TunnelEditor: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var tunnel: TunnelConfig
    @State private var visitorPassword = ""
    @State private var showPassword = false
    @State private var allow = ""
    @State private var block = ""
    @State private var publicPaths = ""
    @State private var error: String?
    @State private var confirmDelete = false
    let isNew: Bool

    init(tunnel: TunnelConfig, isNew: Bool) {
        _tunnel = State(initialValue: tunnel)
        _allow = State(initialValue: tunnel.allow.joined(separator: "\n"))
        _block = State(initialValue: tunnel.block.joined(separator: "\n"))
        _publicPaths = State(initialValue: tunnel.publicPaths.joined(separator: "\n"))
        self.isNew = isNew
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Form {
                Section {
                    TextField("Name", text: $tunnel.label, prompt: Text("Shown in the app only"))
                    TextField("Local port or address", text: $tunnel.target, prompt: Text("3000"))
                    TextField("Subdomain", text: $tunnel.subdomain, prompt: Text("random"))
                    Picker("Host header", selection: $tunnel.hostHeader) {
                        Text("Public host (default)").tag("preserve")
                        Text("Rewrite to local address (Vite, webpack)").tag("rewrite")
                    }
                }
                Section("Who can visit") {
                    HStack {
                        Group {
                            if showPassword {
                                TextField("Visitor password", text: $visitorPassword, prompt: Text("empty = no password"))
                            } else {
                                SecureField("Visitor password", text: $visitorPassword, prompt: Text("empty = no password"))
                            }
                        }
                        Button(showPassword ? "Hide" : "Show") { showPassword.toggle() }
                        Button("Generate") {
                            visitorPassword = Self.generatePassword()
                            showPassword = true
                        }
                    }
                    LabeledContent("Only allow these IPs") {
                        LinesEditor(text: $allow, placeholder: "everyone · one IP or CIDR range per line")
                    }
                    LabeledContent("Block these IPs") {
                        LinesEditor(text: $block, placeholder: "one IP or CIDR range per line")
                    }
                    LabeledContent("Public paths") {
                        LinesEditor(text: $publicPaths, placeholder: "none · paths that skip the password, e.g. /public")
                    }
                }
            }
            .formStyle(.grouped)

            if let error {
                Text(error).foregroundStyle(.red).padding(.horizontal, 20)
            }
            HStack {
                if !isNew {
                    Button("Delete", role: .destructive) { confirmDelete = true }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(20)
        }
        .frame(width: 560)
        .onAppear { visitorPassword = model.visitorPassword(for: tunnel.id) }
        .confirmationDialog("Delete \(tunnel.name.isEmpty ? "this tunnel" : tunnel.name)?", isPresented: $confirmDelete) {
            Button("Delete", role: .destructive) {
                model.deleteTunnel(tunnel.id)
                dismiss()
            }
        } message: {
            Text("It stops if it's running, and its settings and visitor password are removed.")
        }
    }

    private func save() {
        var next = tunnel
        next.allow = Self.lines(allow)
        next.block = Self.lines(block)
        next.publicPaths = Self.lines(publicPaths)
        if let message = model.saveTunnel(next, visitorPassword: visitorPassword) {
            error = message
        } else {
            dismiss()
        }
    }

    private static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: { $0.isNewline || $0 == "," })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// 20 characters from a set without look-alikes, from the system's secure random source.
    private static func generatePassword() -> String {
        let alphabet = Array("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        var generator = SystemRandomNumberGenerator()
        return String((0..<20).map { _ in alphabet.randomElement(using: &generator)! })
    }
}

private struct LinesEditor: View {
    @Binding var text: String
    let placeholder: String

    var body: some View {
        ZStack(alignment: .topLeading) {
            TextEditor(text: $text)
                .font(.system(.body, design: .monospaced))
                .frame(height: 54)
            if text.isEmpty {
                Text(placeholder)
                    .foregroundStyle(.tertiary)
                    .padding(.horizontal, 5)
                    .allowsHitTesting(false)
            }
        }
    }
}

struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var server = ""
    @State private var user = ""
    @State private var password = ""
    @State private var notifyNewIPs = true
    @State private var notifyDenied = true
    @State private var autoLockMinutes = 15
    @State private var testResult: (ok: Bool, message: String)?
    @State private var testing = false
    @State private var error: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            Form {
                Section {
                    TextField("Server", text: $server, prompt: Text("tunnel.example.com"))
                    TextField("User", text: $user)
                    SecureField("Password", text: $password)
                    HStack {
                        Button(testing ? "Testing…" : "Test login", action: test)
                            .disabled(testing)
                        if let testResult {
                            Text(testResult.message).foregroundStyle(testResult.ok ? .green : .red)
                        }
                    }
                } header: {
                    Text("Server login")
                } footer: {
                    Text("The server's base address, not a tunnel's (example.com, not myapp.example.com). Ask whoever runs the server for a user and password.")
                        .foregroundStyle(.secondary)
                }
                Section("Notifications") {
                    Toggle("A new IP visits a tunnel", isOn: $notifyNewIPs)
                    Toggle("A visitor is denied (wrong password, blocked IP)", isOn: $notifyDenied)
                }
                Section("Security") {
                    Picker("Lock the app after", selection: $autoLockMinutes) {
                        Text("5 minutes idle").tag(5)
                        Text("15 minutes idle").tag(15)
                        Text("1 hour idle").tag(60)
                        Text("Never").tag(0)
                    }
                }
            }
            .formStyle(.grouped)
            if let error {
                Text(error).foregroundStyle(.red).padding(.horizontal, 20)
            }
            HStack {
                Text("Passwords are kept in your Keychain.").font(.caption).foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }
                    .keyboardShortcut(.cancelAction)
                Button("Save", action: save)
                    .keyboardShortcut(.defaultAction)
            }
            .padding(20)
        }
        .frame(width: 520)
        .onAppear {
            server = model.settings.server
            user = model.settings.user
            password = model.serverPassword
            notifyNewIPs = model.settings.notifyNewIPs
            notifyDenied = model.settings.notifyDenied
            autoLockMinutes = model.settings.autoLockMinutes
        }
    }

    private func test() {
        let server = server.trimmingCharacters(in: .whitespaces)
        let user = user.trimmingCharacters(in: .whitespaces)
        guard !server.isEmpty, !user.isEmpty, !password.isEmpty else {
            testResult = (false, "Fill in the server, user and password first.")
            return
        }
        testing = true
        testResult = nil
        let password = password
        Task {
            do {
                let message = try await TunnelRunner.checkLogin(server: server, user: user, password: password)
                testResult = (true, message)
            } catch {
                testResult = (false, error.localizedDescription)
            }
            testing = false
        }
    }

    private func save() {
        if let message = model.saveAccount(server: server, user: user, password: password,
                                           notifyNewIPs: notifyNewIPs, notifyDenied: notifyDenied,
                                           autoLockMinutes: autoLockMinutes) {
            error = message
        } else {
            dismiss()
        }
    }
}
