import Foundation

/// Runs one tunnel as a `burrow http --json` child process and collects what it
/// reports. The child quits on its own when this app goes away, because it exits
/// once its stdin closes.
@MainActor
final class TunnelRunner: ObservableObject {
    static let maxRecords = 500

    let id: String
    @Published private(set) var running = false
    @Published private(set) var online = false
    @Published private(set) var url: String?
    @Published private(set) var error: String?
    /// Newest first.
    @Published private(set) var records: [Record] = []

    /// Called with each new record, e.g. for notifications.
    var onRecord: ((Record) -> Void)?

    private var process: Process?
    private var stdin: Pipe?
    private var buffer = Data()
    private var stderrText = ""

    init(id: String) {
        self.id = id
    }

    /// The `burrow` binary bundled in the app (Contents/MacOS/burrow-cli).
    static var binary: URL? {
        Bundle.main.url(forAuxiliaryExecutable: "burrow-cli")
    }

    func start(arguments: [String], environment: [String: String]) {
        stop()
        guard let binary = Self.binary else {
            error = "The burrow binary is missing from the app. Reinstall it with ./install.sh."
            return
        }
        let process = Process()
        process.executableURL = binary
        process.arguments = arguments
        process.environment = Self.childEnvironment(adding: environment)

        let stdin = Pipe()
        let stdout = Pipe()
        let stderr = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr

        stdout.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let data = handle.availableData
            Task { @MainActor in self?.received(data) }
        }
        stderr.fileHandleForReading.readabilityHandler = { [weak self] handle in
            let text = String(decoding: handle.availableData, as: UTF8.self)
            Task { @MainActor in self?.stderrText += text }
        }
        process.terminationHandler = { [weak self] finished in
            let status = finished.terminationStatus
            stdout.fileHandleForReading.readabilityHandler = nil
            stderr.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor in self?.finished(process: finished, status: status) }
        }

        error = nil
        stderrText = ""
        buffer = Data()
        do {
            try process.run()
            self.process = process
            self.stdin = stdin
            running = true
        } catch {
            self.error = "Can't start burrow: \(error.localizedDescription)"
        }
    }

    func stop() {
        guard let process else { return }
        self.process = nil
        // Closing stdin makes the child quit; terminate in case it doesn't.
        try? stdin?.fileHandleForWriting.close()
        stdin = nil
        if process.isRunning { process.terminate() }
        running = false
        online = false
    }

    func clear() {
        records.removeAll()
    }

    // MARK: Output

    private func received(_ data: Data) {
        buffer.append(data)
        while let newline = buffer.firstIndex(of: UInt8(ascii: "\n")) {
            let line = buffer[buffer.startIndex..<newline]
            buffer.removeSubrange(buffer.startIndex...newline)
            handle(line: Data(line))
        }
    }

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return decoder
    }()

    private struct Event: Decodable {
        let event: String
    }

    private func handle(line: Data) {
        guard let kind = try? Self.decoder.decode(Event.self, from: line) else { return }
        switch kind.event {
        case "status":
            guard let status = try? Self.decoder.decode(TunnelStatus.self, from: line) else { return }
            online = status.online
            if let url = status.url { self.url = url }
            error = status.error
        case "request":
            guard let record = try? Self.decoder.decode(Record.self, from: line) else { return }
            records.insert(record, at: 0)
            if records.count > Self.maxRecords { records.removeLast(records.count - Self.maxRecords) }
            onRecord?(record)
        default:
            break
        }
    }

    private func finished(process finished: Process, status: Int32) {
        // A newer process may have replaced this one already.
        guard process == nil || process === finished else { return }
        process = nil
        stdin = nil
        running = false
        online = false
        if status != 0, let message = Self.lastError(in: stderrText) {
            error = message
        }
    }

    /// The child's last `error: …` line, without the prefix.
    nonisolated private static func lastError(in text: String) -> String? {
        let lines = text.split(whereSeparator: \.isNewline).map { String($0) }
        guard let line = lines.last(where: { $0.hasPrefix("error: ") }) ?? lines.last else { return nil }
        var message = line.hasPrefix("error: ") ? String(line.dropFirst(7)) : line
        if let first = message.first { message = first.uppercased() + message.dropFirst() }
        return message
    }

    /// This app's environment without any burrow settings the user may have exported,
    /// plus `extra`. Passwords go in the environment, never in arguments, so other
    /// users of the Mac can't see them in `ps`.
    nonisolated static func childEnvironment(adding extra: [String: String]) -> [String: String] {
        var environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("BURROW_") }
        environment["NO_COLOR"] = "1"
        environment.merge(extra) { _, new in new }
        return environment
    }
}

extension TunnelRunner {
    /// Runs `burrow login --check` and returns its message, or throws the error it printed.
    static func checkLogin(server: String, user: String, password: String) async throws -> String {
        guard let binary else { throw LoginError("The burrow binary is missing from the app.") }
        let process = Process()
        process.executableURL = binary
        process.arguments = ["login", "--check", "--server", server, "--user", user]
        process.environment = childEnvironment(adding: ["BURROW_PASSWORD": password])
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output
        process.standardInput = FileHandle.nullDevice
        return try await withCheckedThrowingContinuation { continuation in
            process.terminationHandler = { finished in
                let text = String(decoding: output.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if finished.terminationStatus == 0 {
                    continuation.resume(returning: text)
                } else {
                    let message = lastError(in: text) ?? "The login failed."
                    continuation.resume(throwing: LoginError(message.replacingOccurrences(of: "The server refused the login: ", with: "")))
                }
            }
            do {
                try process.run()
            } catch {
                continuation.resume(throwing: error)
            }
        }
    }
}

struct LoginError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}
