import AppKit
import SwiftUI

struct TunnelDetailView: View {
    @EnvironmentObject private var model: AppModel
    let tunnel: TunnelConfig
    @ObservedObject var runner: TunnelRunner
    let onEdit: () -> Void

    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", allowed = "Allowed", denied = "Denied"
        var id: String { rawValue }
    }

    @State private var filter = Filter.all
    @State private var search = ""
    @State private var selected: Record.ID?

    private var shown: [Record] {
        runner.records.filter { record in
            switch filter {
            case .all: break
            case .allowed: if record.denied != nil { return false }
            case .denied: if record.denied == nil { return false }
            }
            guard !search.isEmpty else { return true }
            return record.path.localizedCaseInsensitiveContains(search) || (record.clientIp ?? "").contains(search)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            header.padding(20)
            if let error = runner.error {
                Text(error)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.12), in: RoundedRectangle(cornerRadius: 8))
                    .padding([.horizontal, .bottom], 20)
                    .textSelection(.enabled)
            }
            stats.padding(.horizontal, 20).padding(.bottom, 12)
            Divider()
            HSplitView {
                requestTable.frame(minWidth: 420)
                if let record = runner.records.first(where: { $0.id == selected }) {
                    RequestDetail(record: record, tunnel: tunnel, onClose: { selected = nil })
                        .frame(minWidth: 280, idealWidth: 340)
                }
            }
        }
    }

    // MARK: Header

    private var stateLabel: (String, Color) {
        if runner.online { return ("Online", .green) }
        if runner.running { return ("Connecting", .orange) }
        return ("Stopped", .secondary)
    }

    private var header: some View {
        HStack(alignment: .top) {
            VStack(alignment: .leading, spacing: 6) {
                Text(tunnel.name).font(.title2.bold())
                HStack(spacing: 8) {
                    Text(stateLabel.0)
                        .font(.caption)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2)
                        .overlay(Capsule().stroke(stateLabel.1))
                        .foregroundStyle(stateLabel.1)
                    if let url = runner.url, let link = URL(string: url), ["http", "https"].contains(link.scheme ?? "") {
                        Link(url, destination: link)
                        Button("Copy") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(url, forType: .string)
                        }
                        .buttonStyle(.link)
                    } else {
                        Text(tunnel.subdomain.isEmpty ? "random name on start" : "\(tunnel.subdomain).\(model.settings.server)")
                            .foregroundStyle(.secondary)
                    }
                    Text("→ \(tunnel.target)").foregroundStyle(.secondary)
                }
                chips
            }
            Spacer()
            Button("Edit", action: onEdit)
            Button(runner.running ? "Stop" : "Start") {
                runner.running ? model.stop(tunnel.id) : model.start(tunnel.id)
            }
            .keyboardShortcut(.defaultAction)
        }
    }

    private var chips: some View {
        HStack(spacing: 6) {
            let protected = !model.visitorPassword(for: tunnel.id).isEmpty
            if protected { Chip("🔒 Password") }
            if !tunnel.allow.isEmpty { Chip("Only \(tunnel.allow.count) IP rule\(tunnel.allow.count == 1 ? "" : "s")") }
            if !tunnel.block.isEmpty { Chip("\(tunnel.block.count) blocked") }
            if protected && !tunnel.publicPaths.isEmpty {
                Chip("\(tunnel.publicPaths.count) public path\(tunnel.publicPaths.count == 1 ? "" : "s")", warn: true)
            }
            if !protected && tunnel.allow.isEmpty { Chip("Public: anyone with the link", warn: true) }
        }
    }

    // MARK: Requests

    private var stats: some View {
        HStack(spacing: 24) {
            Stat(value: runner.records.count, label: "requests")
            Stat(value: Set(runner.records.compactMap(\.clientIp)).count, label: "visitor IPs")
            Stat(value: runner.records.filter { $0.denied != nil }.count, label: "denied")
            Spacer()
            Picker("Filter", selection: $filter) {
                ForEach(Filter.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 220)
            TextField("Filter by path or IP", text: $search)
                .textFieldStyle(.roundedBorder)
                .frame(width: 180)
            Button("Clear") {
                runner.clear()
                selected = nil
            }
        }
    }

    private var requestTable: some View {
        Table(shown, selection: $selected) {
            TableColumn("Time") { Text($0.date, style: .time).foregroundStyle(.secondary) }
                .width(80)
            TableColumn("Visitor") { Text($0.clientIp ?? "") }
                .width(min: 90, ideal: 120)
            TableColumn("Method") { Text($0.method).fontWeight(.semibold) }
                .width(60)
            TableColumn("Path") { Text($0.path).font(.system(.body, design: .monospaced)).lineLimit(1) }
            TableColumn("Status") { record in
                Text(record.denied != nil ? "\(record.status) denied" : "\(record.status)")
                    .foregroundStyle(statusColor(record.status))
            }
            .width(90)
            TableColumn("Took") { record in
                Text(record.denied != nil ? "" : formatDuration(record.durationMs)).foregroundStyle(.secondary)
            }
            .width(70)
        }
        .overlay {
            if shown.isEmpty {
                Text(runner.records.isEmpty ? "No requests yet. Open the public URL and they'll show up here." : "Nothing matches the filter.")
                    .foregroundStyle(.secondary)
            }
        }
    }
}

struct RequestDetail: View {
    @EnvironmentObject private var model: AppModel
    let record: Record
    let tunnel: TunnelConfig
    let onClose: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("\(record.status)").foregroundStyle(statusColor(record.status)).bold()
                    Text("\(record.method) \(record.path)").font(.system(.body, design: .monospaced)).textSelection(.enabled)
                    Spacer()
                    Button(action: onClose) { Image(systemName: "xmark") }
                        .buttonStyle(.borderless)
                        .help("Close details")
                }
                Text([record.date.formatted(date: .omitted, time: .standard),
                      record.denied == nil ? formatDuration(record.durationMs) : nil,
                      record.clientIp.map { "from \($0)" }].compactMap { $0 }.joined(separator: " · "))
                    .foregroundStyle(.secondary)
                if let denied = record.denied {
                    Text("Turned away by the server (\(Record.deniedReason(denied))). It never reached your app.")
                        .foregroundStyle(.orange)
                }
                if let ip = record.clientIp {
                    let blocked = tunnel.block.contains(ip)
                    Button(blocked ? "\(ip) is blocked" : "Block \(ip)") { model.block(ip: ip, in: tunnel.id) }
                        .disabled(blocked)
                }
                HeaderTable(title: "Request headers", headers: record.requestHeaders)
                if !record.responseHeaders.isEmpty {
                    HeaderTable(title: "Response headers", headers: record.responseHeaders)
                }
            }
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

/// Header values that may hold a visitor's credentials stay hidden until clicked,
/// so they don't leak in a screen share.
private struct HeaderTable: View {
    static let sensitive: Set<String> = ["authorization", "proxy-authorization", "cookie", "set-cookie"]
    let title: String
    let headers: [[String]]
    @State private var revealed: Set<Int> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.headline).padding(.top, 8)
            ForEach(Array(headers.enumerated()), id: \.offset) { index, pair in
                let name = pair.first ?? ""
                let value = pair.count > 1 ? pair[1] : ""
                HStack(alignment: .top) {
                    Text(name).foregroundStyle(.secondary).frame(width: 140, alignment: .leading)
                    if Self.sensitive.contains(name.lowercased()) && !revealed.contains(index) {
                        Text("hidden · click to show")
                            .italic()
                            .foregroundStyle(.secondary)
                            .onTapGesture { revealed.insert(index) }
                            .help("May contain a password or session. Click to show.")
                    } else {
                        Text(value).textSelection(.enabled)
                    }
                }
                .font(.system(.caption, design: .monospaced))
            }
        }
    }
}

private struct Chip: View {
    let text: String
    let warn: Bool
    init(_ text: String, warn: Bool = false) {
        self.text = text
        self.warn = warn
    }

    var body: some View {
        Text(text)
            .font(.caption)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background((warn ? Color.orange : Color.secondary).opacity(0.15), in: Capsule())
    }
}

private struct Stat: View {
    let value: Int
    let label: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 4) {
            Text("\(value)").font(.title3.bold())
            Text(label).foregroundStyle(.secondary)
        }
    }
}

func statusColor(_ status: Int) -> Color {
    switch status {
    case 500...: return .red
    case 400..<500: return .orange
    case 300..<400: return .teal
    default: return .green
    }
}

func formatDuration(_ ms: Double) -> String {
    ms < 1000 ? "\(Int(ms.rounded())) ms" : String(format: "%.2f s", ms / 1000)
}
