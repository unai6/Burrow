import Foundation

/// Everything the app saves except secrets, in ~/Library/Application Support/Burrow.
struct Settings: Codable, Equatable {
    var server = ""
    var user = ""
    var tunnels: [TunnelConfig] = []
    var notifyNewIPs = true
    var notifyDenied = true
    /// Lock the app after this many idle minutes; 0 never locks.
    var autoLockMinutes = 15

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let defaults = Settings()
        server = try c.decodeIfPresent(String.self, forKey: .server) ?? defaults.server
        user = try c.decodeIfPresent(String.self, forKey: .user) ?? defaults.user
        tunnels = try c.decodeIfPresent([TunnelConfig].self, forKey: .tunnels) ?? defaults.tunnels
        notifyNewIPs = try c.decodeIfPresent(Bool.self, forKey: .notifyNewIPs) ?? defaults.notifyNewIPs
        notifyDenied = try c.decodeIfPresent(Bool.self, forKey: .notifyDenied) ?? defaults.notifyDenied
        autoLockMinutes = try c.decodeIfPresent(Int.self, forKey: .autoLockMinutes) ?? defaults.autoLockMinutes
    }
}

struct TunnelConfig: Codable, Equatable, Identifiable, Hashable {
    var id = UUID().uuidString
    /// Shown in the app only.
    var label = ""
    /// A port (3000), host:port, or http://host:port.
    var target = ""
    /// Empty for a random name.
    var subdomain = ""
    /// `preserve`, `rewrite` or a fixed value.
    var hostHeader = "preserve"
    var allow: [String] = []
    var block: [String] = []
    /// Path prefixes that skip the visitor password.
    var publicPaths: [String] = []

    var name: String { label.isEmpty ? target : label }

    init() {}

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        label = try c.decodeIfPresent(String.self, forKey: .label) ?? ""
        target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        subdomain = try c.decodeIfPresent(String.self, forKey: .subdomain) ?? ""
        hostHeader = try c.decodeIfPresent(String.self, forKey: .hostHeader) ?? "preserve"
        allow = try c.decodeIfPresent([String].self, forKey: .allow) ?? []
        block = try c.decodeIfPresent([String].self, forKey: .block) ?? []
        publicPaths = try c.decodeIfPresent([String].self, forKey: .publicPaths) ?? []
    }
}

/// Passwords, kept as one Keychain item so macOS asks about access at most once.
struct Secrets: Codable, Equatable {
    var serverPassword = ""
    /// Tunnel id → visitor password. Missing or empty: no password.
    var visitorPasswords: [String: String] = [:]
}

/// A request (or a visitor the server turned away), from `burrow http --json`.
struct Record: Codable, Identifiable, Hashable {
    let id: Int
    /// Unix time in milliseconds.
    let time: Double
    let method: String
    let path: String
    let status: Int
    let durationMs: Double
    let clientIp: String?
    let requestHeaders: [[String]]
    let responseHeaders: [[String]]
    /// `password`, `locked`, `blocked` or `not-allowed` when the server turned it away.
    let denied: String?

    var date: Date { Date(timeIntervalSince1970: time / 1000) }

    static func deniedReason(_ code: String) -> String {
        switch code {
        case "password": return "wrong password"
        case "locked": return "too many wrong passwords"
        case "blocked": return "blocked IP"
        case "not-allowed": return "IP not on the allow list"
        default: return "denied"
        }
    }
}

/// The tunnel's state, from `burrow http --json`.
struct TunnelStatus: Codable, Equatable {
    let online: Bool
    let url: String?
    let error: String?
}

/// Reads and writes `Settings` as JSON, readable only by this user.
enum SettingsStore {
    static var url: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Burrow", isDirectory: true)
        return dir.appendingPathComponent("settings.json")
    }

    static func load() -> Settings {
        guard let data = try? Data(contentsOf: url) else { return Settings() }
        return (try? JSONDecoder().decode(Settings.self, from: data)) ?? Settings()
    }

    static func save(_ settings: Settings) throws {
        let dir = url.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        try encoder.encode(settings).write(to: url, options: [.atomic])
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
    }
}

/// Checks that mirror the ones `burrow` makes, so mistakes show up in the editor
/// instead of when the tunnel starts.
enum Validate {
    static let minPasswordLength = 8

    static func subdomain(_ name: String) -> Bool {
        name.isEmpty || (name.count <= 63
            && name.allSatisfy { ("a"..."z").contains($0) || ("0"..."9").contains($0) || $0 == "-" }
            && !name.hasPrefix("-") && !name.hasSuffix("-"))
    }

    static func publicPath(_ path: String) -> Bool {
        path.hasPrefix("/")
            && !path.contains(where: { "?#%\\".contains($0) })
            && !path.split(separator: "/", omittingEmptySubsequences: false).contains { $0 == "." || $0 == ".." }
    }

    static func ipRule(_ rule: String) -> Bool {
        let parts = rule.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let address = parts.first else { return false }
        if parts.count == 2 {
            guard let bits = Int(parts[1]) else { return false }
            let max = address.contains(":") ? 128 : 32
            guard (0...max).contains(bits) else { return false }
        }
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, String(address), &v4) == 1 || inet_pton(AF_INET6, String(address), &v6) == 1
    }
}
