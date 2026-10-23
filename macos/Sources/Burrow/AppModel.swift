import AppKit
import Foundation
import LocalAuthentication
import UserNotifications

/// The app's state: settings, passwords, the lock, and a runner per tunnel.
@MainActor
final class AppModel: ObservableObject {
    @Published private(set) var settings = SettingsStore.load()
    @Published private(set) var locked = true
    @Published var selection: String?
    /// Something went wrong outside a tunnel, e.g. saving the settings.
    @Published var alert: String?

    /// Only held while unlocked.
    private var secrets: Secrets?
    private var runners: [String: TunnelRunner] = [:]
    /// Visitor IPs seen per tunnel, for "new visitor" notifications.
    private var seenIPs: [String: Set<String>] = [:]
    private var lastActivity = Date()
    private var activityMonitor: Any?
    private var lockTimer: Timer?

    init() {
        selection = settings.tunnels.first?.id
        activityMonitor = NSEvent.addLocalMonitorForEvents(matching: [.keyDown, .leftMouseDown, .rightMouseDown, .scrollWheel, .mouseMoved]) { [weak self] event in
            self?.lastActivity = Date()
            return event
        }
        lockTimer = Timer.scheduledTimer(withTimeInterval: 20, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.lockIfIdle() }
        }
    }

    var configured: Bool { !settings.server.isEmpty && !settings.user.isEmpty }

    func runner(for id: String) -> TunnelRunner {
        if let runner = runners[id] { return runner }
        let runner = TunnelRunner(id: id)
        runner.onRecord = { [weak self] record in self?.notify(about: record, tunnel: id) }
        runners[id] = runner
        return runner
    }

    func tunnel(_ id: String?) -> TunnelConfig? {
        settings.tunnels.first { $0.id == id }
    }

    // MARK: Lock

    /// Asks for Touch ID or the Mac's password, then loads the passwords.
    func unlock() async {
        let context = LAContext()
        var problem: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &problem) else {
            alert = problem?.localizedDescription ?? "This Mac can't confirm it's you."
            return
        }
        do {
            try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "unlock your tunnels and their passwords")
        } catch {
            return
        }
        do {
            secrets = try Keychain.load()
        } catch {
            alert = error.localizedDescription
            return
        }
        lastActivity = Date()
        locked = false
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
    }

    /// Forgets the passwords and hides everything. Running tunnels keep running.
    func lock() {
        secrets = nil
        locked = true
    }

    private func lockIfIdle() {
        guard !locked, settings.autoLockMinutes > 0 else { return }
        if Date().timeIntervalSince(lastActivity) > Double(settings.autoLockMinutes * 60) {
            lock()
        }
    }

    // MARK: Settings

    func visitorPassword(for id: String) -> String {
        secrets?.visitorPasswords[id] ?? ""
    }

    var serverPassword: String { secrets?.serverPassword ?? "" }

    func saveAccount(server: String, user: String, password: String, notifyNewIPs: Bool, notifyDenied: Bool, autoLockMinutes: Int) -> String? {
        guard !locked, var secrets else { return "Unlock the app first." }
        var next = settings
        next.server = server.trimmingCharacters(in: .whitespaces)
        next.user = user.trimmingCharacters(in: .whitespaces)
        next.notifyNewIPs = notifyNewIPs
        next.notifyDenied = notifyDenied
        next.autoLockMinutes = autoLockMinutes
        secrets.serverPassword = password
        return persist(next, secrets)
    }

    /// Saves a new or edited tunnel. Returns an error message if it isn't valid.
    func saveTunnel(_ tunnel: TunnelConfig, visitorPassword: String) -> String? {
        guard !locked, var secrets else { return "Unlock the app first." }
        var tunnel = tunnel
        tunnel.label = tunnel.label.trimmingCharacters(in: .whitespaces)
        tunnel.target = tunnel.target.trimmingCharacters(in: .whitespaces)
        tunnel.subdomain = tunnel.subdomain.trimmingCharacters(in: .whitespaces).lowercased()
        if tunnel.target.isEmpty { return "Enter the local port or address, e.g. 3000." }
        if tunnel.target.hasPrefix("https://") { return "Local HTTPS servers aren't supported; use a plain HTTP port." }
        if !Validate.subdomain(tunnel.subdomain) { return "The subdomain may only use a-z, 0-9 and '-', up to 63 characters." }
        if !visitorPassword.isEmpty && visitorPassword.count < Validate.minPasswordLength {
            return "The visitor password needs at least \(Validate.minPasswordLength) characters."
        }
        if let bad = (tunnel.allow + tunnel.block).first(where: { !Validate.ipRule($0) }) {
            return "'\(bad)' isn't an IP address or CIDR range."
        }
        if let bad = tunnel.publicPaths.first(where: { !Validate.publicPath($0) }) {
            return "'\(bad)' isn't a valid public path. Use one like /public, without . or .. parts."
        }
        var next = settings
        if let index = next.tunnels.firstIndex(where: { $0.id == tunnel.id }) {
            next.tunnels[index] = tunnel
        } else {
            next.tunnels.append(tunnel)
        }
        secrets.visitorPasswords[tunnel.id] = visitorPassword.isEmpty ? nil : visitorPassword
        if let error = persist(next, secrets) { return error }
        selection = tunnel.id
        // A running tunnel picks up the change right away.
        if runners[tunnel.id]?.running == true { start(tunnel.id) }
        return nil
    }

    func deleteTunnel(_ id: String) {
        guard !locked, var secrets else { return }
        runners[id]?.stop()
        runners[id] = nil
        var next = settings
        next.tunnels.removeAll { $0.id == id }
        secrets.visitorPasswords[id] = nil
        if let error = persist(next, secrets) { alert = error }
        selection = settings.tunnels.first?.id
    }

    /// Adds `ip` to the tunnel's block list and restarts it if it runs.
    func block(ip: String, in id: String) {
        guard var tunnel = tunnel(id), !tunnel.block.contains(ip) else { return }
        tunnel.block.append(ip)
        if let error = saveTunnel(tunnel, visitorPassword: visitorPassword(for: id)) { alert = error }
    }

    private func persist(_ next: Settings, _ nextSecrets: Secrets) -> String? {
        do {
            try Keychain.save(nextSecrets)
            try SettingsStore.save(next)
        } catch {
            return error.localizedDescription
        }
        settings = next
        secrets = nextSecrets
        return nil
    }

    // MARK: Tunnels

    func start(_ id: String) {
        guard let tunnel = tunnel(id) else { return }
        guard configured else {
            alert = "Set up the server login in Settings first."
            return
        }
        guard !locked, let secrets else { return }
        var arguments = ["http", "--json", "--no-inspect", "--server", settings.server, "--user", settings.user, "--host-header", tunnel.hostHeader]
        if !tunnel.subdomain.isEmpty { arguments += ["--subdomain", tunnel.subdomain] }
        if !tunnel.allow.isEmpty { arguments += ["--allow-ip", tunnel.allow.joined(separator: ",")] }
        if !tunnel.block.isEmpty { arguments += ["--block-ip", tunnel.block.joined(separator: ",")] }
        if !tunnel.publicPaths.isEmpty { arguments += ["--public-path", tunnel.publicPaths.joined(separator: ",")] }
        // `--` so a target can never be read as an option.
        arguments += ["--", tunnel.target]

        var environment = ["BURROW_PASSWORD": secrets.serverPassword]
        if let visitor = secrets.visitorPasswords[id], !visitor.isEmpty {
            environment["BURROW_VISITOR_PASSWORD"] = visitor
        }
        let runner = runner(for: id)
        seenIPs[id] = Set(runner.records.compactMap(\.clientIp))
        runner.start(arguments: arguments, environment: environment)
    }

    func stop(_ id: String) {
        runners[id]?.stop()
    }

    func stopAll() {
        runners.values.forEach { $0.stop() }
    }

    // MARK: Notifications

    private func notify(about record: Record, tunnel id: String) {
        let name = tunnel(id)?.name ?? "a tunnel"
        let ip = record.clientIp ?? "unknown"
        let content = UNMutableNotificationContent()
        if let denied = record.denied {
            guard settings.notifyDenied else { return }
            content.title = "Visitor denied on \(name)"
            content.body = "\(Record.deniedReason(denied)) from \(ip) (\(record.method) \(record.path))"
        } else {
            guard seenIPs[id, default: []].insert(ip).inserted, settings.notifyNewIPs else { return }
            content.title = "New visitor on \(name)"
            content.body = "\(ip) opened \(record.path)"
        }
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}
