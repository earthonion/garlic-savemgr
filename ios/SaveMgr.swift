import Foundation

struct Profile: Decodable, Identifiable {
    let id: String
    let name: String
}

struct Save: Decodable, Equatable {
    let title_id: String
    let title_name: String
    let save_name: String
    let uid: String
    let type: String
    let backup: Bool
    let usb: Bool

    var title: String { title_name.isEmpty ? title_id : title_name }
    var slot: String { save_name.hasPrefix("sdimg_") ? String(save_name.dropFirst(6)) : save_name }
    var source: String { usb ? "USB" : backup ? "Backup" : "Console" }
    var filename: String {
        title_id + "_" + save_name + (type == "ps4" ? ".zip" : "")
    }
}

struct Library {
    let profiles: [Profile]
    let saves: [Save]
}

struct OnlineSave: Decodable, Identifiable {
    let id: String
    let title_id: String?
    let title: String?
    let name: String?
    let description: String?
    let state: String?
    let size_bytes: Int64?

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        if let number = try? values.decode(Int64.self, forKey: .id) {
            id = String(number)
        } else {
            id = try values.decode(String.self, forKey: .id)
        }
        title_id = try values.decodeIfPresent(String.self, forKey: .title_id)
        title = try values.decodeIfPresent(String.self, forKey: .title)
        name = try values.decodeIfPresent(String.self, forKey: .name)
        description = try values.decodeIfPresent(String.self, forKey: .description)
        state = try values.decodeIfPresent(String.self, forKey: .state)
        size_bytes = try values.decodeIfPresent(Int64.self, forKey: .size_bytes)
    }

    private enum CodingKeys: String, CodingKey {
        case id, title_id, title, name, description, state, size_bytes
    }
}

struct OnlinePage: Decodable {
    let connected: Bool?
    let has_next: Bool?
    let entries: [OnlineSave]?
    let backups: [OnlineSave]?
}

struct SaveError: LocalizedError {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

private struct ResultInfo: Decodable {
    let error: String?
    let ok: Bool?
    let running: Bool?
    let last_ok: Bool?
    let last_error: String?
    let code: String?
    let pending: Bool?
}

final class SaveMgr: NSObject, URLSessionTaskDelegate {
    let address: String
    private var origin: String { "http://\(address):8082" }

    static func valid(_ host: String) -> Bool {
        let parts = host.components(separatedBy: ".")
        let bytes = parts.compactMap { UInt8($0) }
        guard parts.count == 4, bytes.map({ String($0) }) == parts else { return false }
        return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1]))
            || (bytes[0] == 192 && bytes[1] == 168)
    }

    init(_ address: String) throws {
        guard Self.valid(address) else { throw SaveError("Enter a private IPv4 address from your PS5 settings.") }
        self.address = address
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    private func request(_ path: String, post: Bool = false, query: [URLQueryItem] = []) throws -> URLRequest {
        var parts = URLComponents()
        parts.scheme = "http"
        parts.host = address
        parts.port = 8082
        parts.path = "/api/" + path
        if !query.isEmpty {
            parts.queryItems = query
            parts.percentEncodedQuery = parts.percentEncodedQuery?.replacingOccurrences(of: "+", with: "%2B")
        }
        guard let url = parts.url, url.absoluteString.utf8.count < 2048 else {
            throw SaveError("The request is too long.")
        }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 90)
        if path == "users" { request.timeoutInterval = 8 }
        if post {
            request.httpMethod = "POST"
            request.httpBody = Data()
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
        }
        if path.hasPrefix("cloud/") {
            request.setValue(origin, forHTTPHeaderField: "Origin")
            request.setValue("1", forHTTPHeaderField: "X-Garlic-Local")
        }
        return request
    }

    private func decode<T: Decodable>(_ data: Data, _ response: URLResponse) throws -> T {
        let info = try? JSONDecoder().decode(ResultInfo.self, from: data)
        if let error = info?.error, !error.isEmpty { throw SaveError(error) }
        guard (response as? HTTPURLResponse)?.statusCode == 200, info?.ok != false else {
            throw SaveError("SaveMgr could not complete this request.")
        }
        return try JSONDecoder().decode(T.self, from: data)
    }

    private func json<T: Decodable>(_ request: URLRequest) async throws -> T {
        let (data, response) = try await URLSession.shared.data(for: request, delegate: self)
        return try decode(data, response)
    }

    func library() async throws -> Library {
        struct Users: Decodable { let users: [Profile] }
        struct Saves: Decodable { let saves: [Save] }
        let users: Users = try await json(request("users"))
        guard !users.users.isEmpty else { throw SaveError("No profiles found on this PS5.") }
        let saves: Saves = try await json(request("saves"))
        return Library(profiles: users.users, saves: saves.saves)
    }

    private func verify(_ save: Save, _ index: Int) async throws {
        let items = try await library().saves
        guard items.indices.contains(index), items[index] == save else {
            throw SaveError("The library changed. Refresh it and select the save again.")
        }
    }

    func backup(_ save: Save, index: Int) async throws {
        try await verify(save, index)
        let _: ResultInfo = try await json(request("cloud/upload", post: true, query: [
            URLQueryItem(name: "idx", value: String(index)), URLQueryItem(name: "mode", value: "enc")
        ]))
        for _ in 0..<300 {
            let status: ResultInfo = try await json(request("cloud/status"))
            if status.running == false {
                guard status.last_ok == true else {
                    throw SaveError(status.last_error.flatMap { $0.isEmpty ? nil : $0 } ?? "Check the PS5 backup settings.")
                }
                return
            }
            try await Task.sleep(nanoseconds: 2_000_000_000)
        }
        throw SaveError("Check backup progress on your PS5.")
    }

    private func onlineRequest(_ action: String, profile: String, id: String = "") throws -> URLRequest {
        try request("cloud/garlicsaves/" + action, post: true, query: [
            URLQueryItem(name: "uid", value: profile), URLQueryItem(name: "id", value: id)
        ])
    }

    func online(profile: String, catalog: Bool, search: String, page: Int) async throws -> OnlinePage {
        let values: [String: Any] = ["q": search, "platform": "", "page": page]
        let args = String(decoding: try JSONSerialization.data(withJSONObject: values), as: UTF8.self)
        return try await json(onlineRequest(catalog ? "dbcatalog" : "list", profile: profile, id: catalog ? args : ""))
    }

    func link(profile: String, catalog: Bool, poll: Bool) async throws -> String? {
        let action = (catalog ? "db" : "") + (poll ? "poll" : "connect")
        let result: ResultInfo = try await json(onlineRequest(action, profile: profile))
        if result.pending == true { throw SaveError("Approve the code in your browser first.") }
        if poll { return nil }
        guard let code = result.code, !code.isEmpty else { throw SaveError("No approval code received.") }
        return code
    }

    func download(_ save: Save, index: Int) async throws -> URL {
        try await verify(save, index)
        let req = try request("download_raw", query: [URLQueryItem(name: "idx", value: String(index))])
        return try await file(req, name: save.filename, zip: save.type == "ps4")
    }

    func download(_ item: OnlineSave, profile: String, catalog: Bool) async throws -> URL {
        let title = item.title_id ?? ""
        let id = catalog ? item.id + ":" + title : item.id
        let req = try onlineRequest(catalog ? "dbdownload" : "download", profile: profile, id: id)
        return try await file(req, name: catalog ? title + "_" + item.id + ".zip" : item.name ?? "Backup.zip", zip: catalog)
    }

    private func file(_ request: URLRequest, name: String, zip: Bool) async throws -> URL {
        let (temp, response) = try await URLSession.shared.download(for: request, delegate: self)
        defer { try? FileManager.default.removeItem(at: temp) }
        if response.mimeType == "application/json" {
            let _: ResultInfo = try decode(Data(contentsOf: temp), response)
            throw SaveError("SaveMgr returned a status instead of a file.")
        }
        let size = try temp.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
        guard (response as? HTTPURLResponse)?.statusCode == 200,
              ["application/zip", "application/octet-stream", "application/x-zip-compressed"].contains(response.mimeType ?? ""),
              size > 0, response.expectedContentLength < 0 || Int64(size) == response.expectedContentLength else {
            throw SaveError("Incomplete or unexpected download.")
        }
        if zip {
            let file = try FileHandle(forReadingFrom: temp)
            defer { try? file.close() }
            try file.seek(toOffset: UInt64(max(0, size - 65557)))
            let end = try file.readToEnd() ?? Data()
            guard let record = end.range(of: Data([80, 75, 5, 6]), options: .backwards),
                  end.count - record.lowerBound >= 22 else { throw SaveError("Incomplete ZIP archive.") }
        }
        let safe = name.components(separatedBy: CharacterSet(charactersIn: "/\\:").union(.controlCharacters)).joined(separator: "_")
        guard !safe.isEmpty, safe != ".", safe != ".." else { throw SaveError("Invalid filename.") }
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: false)
        let output = folder.appendingPathComponent(safe)
        try FileManager.default.moveItem(at: temp, to: output)
        return output
    }
}
