import SwiftUI
import UIKit

@main
struct GarlicSaveMgrApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
                .preferredColorScheme(.dark)
                .tint(Color(red: 0.72, green: 0.69, blue: 1))
        }
    }
}

private struct Export: Identifiable {
    let url: URL
    var id: URL { url }
}

private struct ExportView: UIViewControllerRepresentable {
    let file: Export

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [file.url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

private enum SectionID: String, CaseIterable {
    case library = "Library"
    case catalog = "Save DB"
    case backups = "My backups"
}

private struct ContentView: View {
    @State private var address = ""
    @State private var client: SaveMgr?
    @State private var library: Library?
    @State private var profile = ""
    @State private var section = SectionID.library
    @State private var search = ""
    @State private var platform = "All"
    @State private var page = 1
    @State private var online: OnlinePage?
    @State private var code: String?
    @State private var busy: String?
    @State private var notice: String?
    @State private var selected: Int?
    @State private var export: Export?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                if let client, let library {
                    connected(client, library)
                } else {
                    welcome
                }
            }
            .disabled(busy != nil)
            .navigationTitle("GarlicSaveMgr")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Text("ALPHA").font(.caption.bold()).foregroundStyle(.orange)
                }
                if client != nil {
                    ToolbarItem(placement: .navigationBarTrailing) {
                        Button("Disconnect") {
                            client = nil
                            library = nil
                            section = .library
                            reset()
                        }.disabled(busy != nil)
                    }
                }
            }
            .overlay {
                if let busy {
                    ProgressView(busy)
                        .padding(24)
                        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18))
                }
            }
            .alert("GarlicSaveMgr", isPresented: Binding(
                get: { notice != nil }, set: { if !$0 { notice = nil } }
            )) {
                Button("OK") { notice = nil }
            } message: { Text(notice ?? "") }
            .sheet(item: $export) { file in
                ExportView(file: file)
                    .onDisappear {
                        try? FileManager.default.removeItem(at: file.url.deletingLastPathComponent())
                    }
            }
        }
    }

    private var welcome: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                Image("Garlic").resizable().scaledToFit().frame(width: 76, height: 76)
                Text("Connect to your PS5").font(.largeTitle.bold())
                Text("Start SaveMgr on your PS5 and connect your iPhone to the same trusted Wi-Fi network.")
                    .foregroundStyle(.secondary)
                TextField("PS5 IP address", text: $address)
                    .keyboardType(.decimalPad)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding()
                    .background(Color.white.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
                Button {
                    run("Connecting") {
                        let server = try SaveMgr(address.trimmingCharacters(in: .whitespacesAndNewlines))
                        let data = try await server.library()
                        profile = data.profiles[0].id
                        library = data
                        client = server
                    }
                } label: {
                    Text("Connect").frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent).controlSize(.large)
                .disabled(!SaveMgr.valid(address.trimmingCharacters(in: .whitespacesAndNewlines)))
                Text("Untested alpha. Keep a separate copy of important saves.").font(.footnote).foregroundStyle(.secondary)
            }.padding(24)
        }.scrollDismissesKeyboard(.interactively)
    }

    private func connected(_ server: SaveMgr, _ data: Library) -> some View {
        VStack(spacing: 12) {
            HStack {
                Label(server.address, systemImage: "wifi").font(.caption).foregroundStyle(.mint)
                Spacer()
                Picker("PS5 profile", selection: $profile) {
                    ForEach(data.profiles) { user in Text(user.name).tag(user.id) }
                }
            }
            Picker("Source", selection: $section) {
                ForEach(SectionID.allCases, id: \.self) { tab in Text(tab.rawValue).tag(tab) }
            }.pickerStyle(.segmented)
            if section != .backups {
                TextField("Search by game or title ID", text: $search)
                    .textFieldStyle(.roundedBorder)
                    .submitLabel(.search)
                    .onSubmit { if section == .catalog { loadOnline(server, page: 1) } }
            }
            if section == .library {
                Picker("Platform", selection: $platform) {
                    ForEach(["All", "PS5", "PS4"], id: \.self) { Text($0) }
                }.pickerStyle(.segmented)
                localList(server, data)
            } else {
                onlineList(server)
            }
        }
        .padding(.horizontal)
        .onChange(of: profile) { _ in reset() }
        .onChange(of: section) { _ in reset() }
    }

    private func reset() {
        code = nil
        online = nil
        search = ""
        page = 1
        selected = nil
    }

    private func localList(_ server: SaveMgr, _ data: Library) -> some View {
        let indices = data.saves.indices.filter { index in
            let save = data.saves[index]
            return save.uid == profile && (platform == "All" || platform == save.type.uppercased())
                && (search.isEmpty || [save.title, save.title_id, save.slot].contains {
                    $0.localizedCaseInsensitiveContains(search)
                })
        }
        return List {
            if indices.isEmpty { Text("No matching saves.").foregroundStyle(.secondary) }
            ForEach(indices, id: \.self) { index in
                let save = data.saves[index]
                DisclosureGroup(isExpanded: Binding(
                    get: { selected == index }, set: { selected = $0 ? index : nil }
                )) {
                    Button("Download encrypted copy") {
                        run("Downloading") { export = Export(url: try await server.download(save, index: index)) }
                    }
                    if !save.usb && !save.backup {
                        Button("Back up to configured destination") {
                            run("Backing up") {
                                try await server.backup(save, index: index)
                                notice = "Backup complete."
                            }
                        }
                    }
                } label: {
                    VStack(alignment: .leading, spacing: 5) {
                        Text(save.title).font(.headline)
                        Text("\(save.type.uppercased()) · \(save.source) · \(save.slot)")
                            .font(.subheadline).foregroundStyle(.secondary)
                        Text(save.title_id).font(.caption.monospaced()).foregroundStyle(.secondary)
                    }.padding(.vertical, 6)
                }
                .buttonStyle(.borderless)
            }
        }
        .listStyle(.plain)
        .scrollDismissesKeyboard(.interactively)
        .refreshable {
            guard busy == nil else { return }
            busy = "Refreshing"
            defer { busy = nil }
            do {
                let fresh = try await server.library()
                selected = nil
                if !fresh.profiles.contains(where: { $0.id == profile }) { profile = fresh.profiles[0].id }
                library = fresh
            } catch { notice = error.localizedDescription }
        }
    }

    private func loadOnline(_ server: SaveMgr, page: Int) {
        run("Loading saves") {
            online = try await server.online(profile: profile, catalog: section == .catalog, search: search, page: page)
            self.page = page
            code = nil
        }
    }

    private func onlineList(_ server: SaveMgr) -> some View {
        let catalog = section == .catalog
        let rows = catalog ? online?.entries ?? [] : (online?.backups ?? []).filter { $0.state == "ready" }
        return List {
            if online?.connected == false {
                if let approvalCode = code {
                    Text(approvalCode).font(.title2.monospaced())
                    if let url = URL(string: "https://garlicsaves.com/device?code=" + approvalCode) {
                        Link("Approve on GarlicSaves", destination: url)
                    }
                    Button("Check approval") {
                        run("Checking approval") {
                            _ = try await server.link(profile: profile, catalog: catalog, poll: true)
                            online = try await server.online(profile: profile, catalog: catalog, search: search, page: 1)
                            code = nil
                        }
                    }
                } else {
                    Button("Link GarlicSaves") {
                        run("Requesting code") { code = try await server.link(profile: profile, catalog: catalog, poll: false) }
                    }
                }
            } else {
                Button(catalog ? "Search Save DB" : "Load backups") { loadOnline(server, page: 1) }
                if online != nil && rows.isEmpty { Text("No saves found.").foregroundStyle(.secondary) }
                ForEach(rows) { item in
                    VStack(alignment: .leading, spacing: 8) {
                        Text(item.title ?? item.name ?? item.title_id ?? "Save").font(.headline)
                        if let title = item.title_id { Text(title).font(.caption.monospaced()) }
                        if let description = item.description {
                            let options = AttributedString.MarkdownParsingOptions(interpretedSyntax: .inlineOnlyPreservingWhitespace)
                            let text = (try? AttributedString(markdown: description, options: options)) ?? AttributedString(description)
                            Text(withoutLinks(text)).font(.subheadline).foregroundStyle(.secondary)
                        }
                        if let size = item.size_bytes { Text(ByteCountFormatter.string(fromByteCount: size, countStyle: .file)) }
                        Button("Download to iPhone") {
                            run("Downloading") {
                                export = Export(url: try await server.download(item, profile: profile, catalog: catalog))
                            }
                        }.buttonStyle(.bordered)
                    }.padding(.vertical, 8)
                }
                if catalog && (page > 1 || online?.has_next == true) {
                    HStack {
                        Button("Previous") { loadOnline(server, page: page - 1) }.disabled(page == 1)
                        Spacer()
                        Text("Page \(page)").font(.caption)
                        Spacer()
                        Button("Next") { loadOnline(server, page: page + 1) }.disabled(online?.has_next != true)
                    }.buttonStyle(.borderless)
                }
            }
        }.listStyle(.plain).scrollDismissesKeyboard(.interactively)
    }

    private func withoutLinks(_ value: AttributedString) -> AttributedString {
        var text = value
        text.link = nil
        return text
    }

    private func run(_ message: String, _ action: @escaping () async throws -> Void) {
        guard busy == nil else { return }
        busy = message
        Task { @MainActor in
            defer { busy = nil }
            do { try await action() }
            catch { notice = error.localizedDescription }
        }
    }
}
