// SPDX-License-Identifier: MPL-2.0

import Cocoa
import Darwin
import Security

private func ensureDefaultConfigFile(at url: URL, generator: () -> Data?) {
    guard !FileManager.default.fileExists(atPath: url.path) else { return }
    guard let data = generator(), !data.isEmpty else { return }
    try? data.write(to: url, options: .atomic)
    try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
}

private struct ManagementEndpoint {
    let port: Int
    let https: Bool
    let managementHost: String
    let peerBind: String
    let sslCertificateURL: URL?

    init(config: Data?, configDirectory: URL? = nil) {
        let json = config.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
        let web = json?["webui"] as? [String: Any]
        let listen = web?["listen"] as? String
        let parsed = listen.flatMap { URLComponents(string: "http://\($0)")?.port }
        port = parsed.flatMap { (1...65535).contains($0) ? $0 : nil } ?? 8888
        https = web?["force_https"] as? Bool == true
        let host = listen.flatMap { URLComponents(string: "http://\($0)")?.host }
        let ipv4 = host?.split(separator: ".", omittingEmptySubsequences: false) ?? []
        if host == "[::1]" || host == "::1" {
            managementHost = "[::1]"
        } else if let host, ipv4.count == 4, ipv4.first == "127",
                  ipv4.allSatisfy({ UInt8($0) != nil }) {
            managementHost = host
        } else {
            managementHost = "127.0.0.1"
        }
        let peerHost = json?["listening_address"] as? String ?? "0.0.0.0"
        let peerPort = json?["listening_port"] as? UInt16 ?? 36481
        let formatted = peerHost.contains(":") && !peerHost.hasPrefix("[") ? "[\(peerHost)]" : peerHost
        peerBind = "\(formatted):\(peerPort)"
        if let rawCert = web?["ssl_certificate"] as? String, !rawCert.isEmpty {
            let expanded = (rawCert as NSString).expandingTildeInPath
            if expanded.hasPrefix("/") {
                sslCertificateURL = URL(fileURLWithPath: expanded)
            } else if let configDirectory {
                sslCertificateURL = configDirectory.appendingPathComponent(expanded)
            } else {
                sslCertificateURL = URL(fileURLWithPath: expanded)
            }
        } else {
            sslCertificateURL = nil
        }
    }

    // Do not expose the menu bar app's management endpoint off loopback.
    var bind: String { "\(managementHost):\(port)" }
    var normalizedHost: String {
        managementHost == "[::1]" ? "::1" : managementHost
    }
    var url: URL { URL(string: "\(https ? "https" : "http")://\(bind)/gui/")! }
    var diagnosticsURL: URL {
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        components.fragment = "diagnostics"
        return components.url!
    }
    var arguments: [String] { ["--listen", peerBind, "--http", bind] }
}

private func isManagementResponse(status: Int, challenge: String?, data: Data?) -> Bool {
    if status == 401 {
        return challenge == "Basic realm=\"Rustle Sync\""
    }
    guard status == 200, let data, let page = String(data: data, encoding: .utf8) else { return false }
    return page.contains("<title>Rustle Sync</title>")
        && (page.contains("/gui/app.js") || page.contains("/gui/login"))
}

private func parsePEMCertificates(data: Data) -> [Data] {
    guard let text = String(data: data, encoding: .utf8) else { return [] }
    let beginMarker = "-----BEGIN CERTIFICATE-----"
    let endMarker = "-----END CERTIFICATE-----"
    var certs: [Data] = []
    var cursor = text.startIndex
    while let start = text.range(of: beginMarker, range: cursor..<text.endIndex),
          let end = text.range(of: endMarker, range: start.upperBound..<text.endIndex) {
        let body = text[start.upperBound..<end.lowerBound]
            .components(separatedBy: .whitespacesAndNewlines)
            .joined()
        if let der = Data(base64Encoded: body), !der.isEmpty {
            certs.append(der)
        }
        cursor = end.upperBound
    }
    return certs
}

private func leafCertificateDER(from trust: SecTrust) -> Data? {
    let leaf: SecCertificate?
    if #available(macOS 12.0, *) {
        leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
    } else {
        leaf = SecTrustGetCertificateCount(trust) > 0 ? SecTrustGetCertificateAtIndex(trust, 0) : nil
    }
    guard let cert = leaf else { return nil }
    return SecCertificateCopyData(cert) as Data
}

private final class PinnedLoopbackSessionDelegate: NSObject, URLSessionTaskDelegate {
    private let expectedHost: String
    private let expectedPort: Int
    private let pinnedCertificates: [Data]
    private let onBasicChallenge: (() -> Void)?

    init(expectedHost: String, expectedPort: Int, pinnedCertificates: [Data],
         onBasicChallenge: (() -> Void)? = nil) {
        self.expectedHost = expectedHost
        self.expectedPort = expectedPort
        self.pinnedCertificates = pinnedCertificates
        self.onBasicChallenge = onBasicChallenge
    }

    private func isExpected(_ protectionSpace: URLProtectionSpace) -> Bool {
        let host = protectionSpace.host
        return protectionSpace.port == expectedPort
            && (host == expectedHost || (expectedHost == "::1" && host == "[::1]"))
    }

    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard isExpected(challenge.protectionSpace) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        var trustError: CFError?
        if SecTrustEvaluateWithError(trust, &trustError) {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        if !pinnedCertificates.isEmpty,
           let leafDER = leafCertificateDER(from: trust),
           pinnedCertificates.contains(leafDER) {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }

        completionHandler(.cancelAuthenticationChallenge, nil)
    }

    // Never follow redirects (including 307/308 that preserve mutation bodies).
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }

    // Menu actions do not acquire or store management credentials. In
    // particular, don't reuse browser login credentials or prompt for them.
    func urlSession(
        _ session: URLSession, task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust {
            urlSession(session, didReceive: challenge, completionHandler: completionHandler)
        } else {
            if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodHTTPBasic,
               challenge.protectionSpace.realm == "Rustle Sync",
               isExpected(challenge.protectionSpace) {
                onBasicChallenge?()
            }
            completionHandler(.rejectProtectionSpace, nil)
        }
    }
}

private func loopbackSession(
    endpoint: ManagementEndpoint, timeout: TimeInterval, resourceTimeout: TimeInterval? = nil,
    onBasicChallenge: (() -> Void)? = nil
) -> URLSession {
    let pinnedCertificates: [Data]
    if endpoint.https, let certificate = endpoint.sslCertificateURL,
       let data = try? Data(contentsOf: certificate) {
        pinnedCertificates = parsePEMCertificates(data: data)
    } else {
        pinnedCertificates = []
    }
    let configuration = URLSessionConfiguration.ephemeral
    configuration.timeoutIntervalForRequest = timeout
    configuration.timeoutIntervalForResource = resourceTimeout ?? timeout
    configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
    configuration.urlCache = nil
    configuration.urlCredentialStorage = nil
    configuration.httpCookieStorage = nil
    configuration.httpShouldSetCookies = false
    // No system proxy for requests bound to the app's own loopback daemon.
    configuration.connectionProxyDictionary = [
        "HTTPEnable": false, "HTTPSEnable": false, "SOCKSEnable": false,
        "ProxyAutoConfigEnable": false, "ProxyAutoDiscoveryEnable": false,
    ]
    let delegate = PinnedLoopbackSessionDelegate(
        expectedHost: endpoint.normalizedHost, expectedPort: endpoint.port,
        pinnedCertificates: pinnedCertificates, onBasicChallenge: onBasicChallenge
    )
    return URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
}

private enum MenuManagementError: LocalizedError, Equatable {
    case authenticationRequired
    case unreachable
    case invalidResponse
    case http(Int)
    case invalidFolder

    var errorDescription: String? {
        switch self {
        case .authenticationRequired: return "Management authentication required. Use Open Web UI to sign in."
        case .unreachable: return "The local management service is unavailable."
        case .invalidResponse: return "The local management service returned an unexpected response."
        case .http(let status): return "The local management request failed (HTTP \(status))."
        case .invalidFolder: return "This folder is no longer available."
        }
    }
}

private enum MenuManagementRequest {
    case client, folders, alerts, session
    case pause(Bool)
    case rescan(String)

    func makeRequest(endpoint: ManagementEndpoint) throws -> URLRequest {
        let spec: (path: String, method: String, body: Data?)
        switch self {
        case .client: spec = ("client", "GET", nil)
        case .folders: spec = ("folders", "GET", nil)
        case .alerts: spec = ("alerts", "GET", nil)
        case .session: spec = ("client/session", "GET", nil)
        case .pause(let paused):
            spec = ("client", "PATCH", Data((paused ? "{\"paused\":true}" : "{\"paused\":false}").utf8))
        case .rescan(let id):
            // The daemon assigns decimal or hex identifiers. Migrated IDs
            // may contain ASCII underscores/hyphens; never interpolate route
            // separators, percent escapes, or dots from a response.
            let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
            guard !id.isEmpty, id.utf8.count <= 128,
                  id.unicodeScalars.allSatisfy({ allowed.contains($0) }) else {
                throw MenuManagementError.invalidFolder
            }
            spec = ("folders/\(id)/rescan", "POST", Data("{}".utf8))
        }
        var request = URLRequest(url: URL(string: "/api/v2/\(spec.path)", relativeTo: endpoint.url)!.absoluteURL)
        request.httpMethod = spec.method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        if let body = spec.body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        return request
    }
}

private struct ManagementEnvelope<Value: Decodable>: Decodable {
    let status: Int
    let data: Value
}

private func decodeMenuResponse<Value: Decodable>(
    _ type: Value.Type, expectedURL: URL, data: Data?, response: URLResponse?, error: Error?
) throws -> Value {
    guard let http = response as? HTTPURLResponse, http.url == expectedURL else {
        if let error = error as? URLError,
           error.code == .userAuthenticationRequired || error.code == .userCancelledAuthentication {
            throw MenuManagementError.authenticationRequired
        }
        throw error == nil ? MenuManagementError.invalidResponse : MenuManagementError.unreachable
    }
    if http.statusCode == 401 { throw MenuManagementError.authenticationRequired }
    guard error == nil else { throw MenuManagementError.unreachable }
    guard http.statusCode == 200 else { throw MenuManagementError.http(http.statusCode) }
    guard http.mimeType == "application/json", let data,
          let envelope = try? JSONDecoder().decode(ManagementEnvelope<Value>.self, from: data),
          envelope.status == 200 else {
        throw MenuManagementError.invalidResponse
    }
    return envelope.data
}

private struct MenuClientStatus: Decodable {
    let paused: Bool
}

private struct MenuFolder: Decodable {
    let id: String
    let name: String
    let path: String?
    let secrettype: String
    let paused: Bool
    let onlinepeerscount: UInt64
    let lastsync: Int64
    let hasError: Bool

    enum CodingKeys: String, CodingKey {
        case id, name, path, secrettype, paused, onlinepeerscount, lastsync, error
    }

    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        id = try values.decode(String.self, forKey: .id)
        name = try values.decode(String.self, forKey: .name)
        path = try values.decodeIfPresent(String.self, forKey: .path)
        secrettype = try values.decode(String.self, forKey: .secrettype)
        paused = try values.decode(Bool.self, forKey: .paused)
        onlinepeerscount = try values.decode(UInt64.self, forKey: .onlinepeerscount)
        lastsync = try values.decode(Int64.self, forKey: .lastsync)
        if let message = try? values.decode(String.self, forKey: .error) {
            hasError = !message.isEmpty
        } else {
            hasError = try values.decode(Int.self, forKey: .error) != 0
        }
    }

    // Avoid letting remote names create extra lines in a native menu.
    var supportsRescan: Bool { secrettype != "advanced" }

    var menuName: String {
        let value = (name.isEmpty ? id : name).components(separatedBy: .newlines).joined(separator: " ")
        return String(value.prefix(80))
    }
}

private func matchingShare(
    for placeholderURL: URL,
    in folders: [MenuFolder]
) -> (folder: MenuFolder, relativePath: String)? {
    guard placeholderURL.isFileURL,
          placeholderURL.pathExtension.lowercased() == "rsls" else {
        return nil
    }
    let resolvedFile = placeholderURL.standardizedFileURL.resolvingSymlinksInPath().path
    var bestMatch: (folder: MenuFolder, rootLength: Int, relativePath: String)?
    for folder in folders {
        guard let rawPath = folder.path, rawPath.hasPrefix("/") else { continue }
        let resolvedRoot = URL(fileURLWithPath: rawPath, isDirectory: true)
            .standardizedFileURL
            .resolvingSymlinksInPath()
            .path
        let prefix = resolvedRoot == "/" ? "/" : resolvedRoot + "/"
        guard resolvedFile.hasPrefix(prefix) else { continue }
        let relativeWithExt = String(resolvedFile.dropFirst(prefix.count))
        guard !relativeWithExt.isEmpty else { continue }
        let relative = String(relativeWithExt.dropLast(5)) // strip ".rsls"
        guard !relative.isEmpty else { continue }
        if bestMatch == nil || resolvedRoot.count > bestMatch!.rootLength {
            bestMatch = (folder, resolvedRoot.count, relative)
        }
    }
    return bestMatch.map { ($0.folder, $0.relativePath) }
}

private func placeholderWebUIURL(
    baseURL: URL,
    match: (folder: MenuFolder, relativePath: String)?
) -> URL {
    guard let match, var components = URLComponents(url: baseURL, resolvingAgainstBaseURL: false) else {
        return baseURL
    }
    var fragment = "folder=\(match.folder.id)"
    if let encodedPath = match.relativePath.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) {
        fragment += "&file=\(encodedPath)"
    }
    components.fragment = fragment
    return components.url ?? baseURL
}

private struct MenuFolders: Decodable {
    let folders: [MenuFolder]
    let disconnectedfolders: [MenuFolder]
}

private struct MenuAlert: Decodable {
    let folder: String
    let acknowledged: Bool
}

private struct MenuAlerts: Decodable {
    let alerts: [MenuAlert]
}

private struct MenuTransferTotals: Decodable {
    let up: UInt64
    let down: UInt64

    func transferred(since previous: MenuTransferTotals) -> Bool {
        // The lifetime counters do not reset with the diagnostics session.
        // An app-managed daemon restart creates a new monitor instead.
        up > previous.up || down > previous.down
    }
}

private struct MenuSession: Decodable {
    let total_transferred: MenuTransferTotals
}

private struct MenuRescanResponse: Decodable {
    let folderid: String
}

private struct MenuSnapshot {
    let client: MenuClientStatus
    let folders: MenuFolders
    let alerts: MenuAlerts
    let session: MenuSession

    enum State: String {
        case checking = "Checking…", syncing = "Syncing", idle = "Idle", paused = "Paused", error = "Error"

        var symbol: String {
            switch self {
            case .checking, .syncing: return "arrow.triangle.2.circlepath"
            case .idle: return "checkmark.circle"
            case .paused: return "pause.circle"
            case .error: return "exclamationmark.triangle"
            }
        }
    }

    func state(previous: MenuSnapshot?) -> State {
        if folders.folders.contains(where: { $0.hasError }) { return .error }
        if client.paused { return .paused }
        guard let previous else { return .checking }
        return session.total_transferred.transferred(since: previous.session.total_transferred) ? .syncing : .idle
    }

    var sharePeerCount: UInt64 {
        folders.folders.reduce(0) { count, folder in
            let (sum, overflow) = count.addingReportingOverflow(folder.onlinepeerscount)
            return overflow ? UInt64.max : sum
        }
    }

    var unreadAlertCount: Int {
        alerts.alerts.filter { !$0.acknowledged }.count
    }

    func status(for folder: MenuFolder, disconnected: Bool, previous: MenuSnapshot?) -> String {
        if disconnected { return "Disconnected" }
        if folder.hasError { return "Error" }
        if client.paused || folder.paused { return "Paused" }
        if let old = previous?.folders.folders.first(where: { $0.id == folder.id }),
           folder.lastsync > old.lastsync {
            return "Recently synced"
        }
        return "Ready"
    }
}

private final class MenuRequestResult<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Value, Error>?

    func store(_ value: Result<Value, Error>) {
        lock.lock()
        defer { lock.unlock() }
        result = value
    }

    func get() throws -> Value {
        lock.lock()
        defer { lock.unlock() }
        guard let result else { throw MenuManagementError.unreachable }
        return try result.get()
    }
}

// Calls are serialized by the menu's utility queue. Nothing blocks AppKit's
// main thread, and invalidation cancels in-flight work on stop or restart.
private final class MenuManagementClient {
    let queue = DispatchQueue(label: "io.github.zhongkechen.rustle-sync.menu-management", qos: .utility)
    private let endpoint: ManagementEndpoint
    private let session: URLSession
    private let authChallenge: ReadinessResult
    private let lock = NSLock()
    private var invalidated = false

    init(endpoint: ManagementEndpoint) {
        self.endpoint = endpoint
        let challenge = ReadinessResult()
        authChallenge = challenge
        session = loopbackSession(endpoint: endpoint, timeout: 2.0, resourceTimeout: 30.0,
                                  onBasicChallenge: { challenge.markReady() })
    }

    func invalidate() {
        lock.lock()
        defer { lock.unlock() }
        guard !invalidated else { return }
        invalidated = true
        session.invalidateAndCancel()
    }

    private func request<Value: Decodable>(_ operation: MenuManagementRequest, as type: Value.Type) throws -> Value {
        if authChallenge.isReady { throw MenuManagementError.authenticationRequired }
        var request = try operation.makeRequest(endpoint: endpoint)
        let timeout: TimeInterval
        if case .rescan = operation {
            // A manual scan may need substantially longer than a read.
            timeout = 30.0
        } else {
            timeout = 2.0
        }
        request.timeoutInterval = timeout
        let expectedURL = request.url!
        let result = MenuRequestResult<Value>()
        let completed = DispatchSemaphore(value: 0)
        lock.lock()
        guard !invalidated else {
            lock.unlock()
            throw MenuManagementError.unreachable
        }
        let task = session.dataTask(with: request) { data, response, error in
            result.store(Result { try decodeMenuResponse(type, expectedURL: expectedURL, data: data, response: response, error: error) })
            completed.signal()
        }
        task.resume()
        lock.unlock()
        guard completed.wait(timeout: .now() + timeout + 1.0) == .success else {
            task.cancel()
            throw authChallenge.isReady ? MenuManagementError.authenticationRequired : MenuManagementError.unreachable
        }
        if authChallenge.isReady { throw MenuManagementError.authenticationRequired }
        return try result.get()
    }

    func snapshot() throws -> MenuSnapshot {
        try MenuSnapshot(
            client: request(.client, as: MenuClientStatus.self),
            folders: request(.folders, as: MenuFolders.self),
            alerts: request(.alerts, as: MenuAlerts.self),
            session: request(.session, as: MenuSession.self)
        )
    }

    func perform(_ operation: MenuManagementRequest) throws {
        switch operation {
        case .pause(let paused):
            let status = try request(operation, as: MenuClientStatus.self)
            guard status.paused == paused else { throw MenuManagementError.invalidResponse }
        case .rescan(let id):
            let result = try request(operation, as: MenuRescanResponse.self)
            guard result.folderid == id else { throw MenuManagementError.invalidResponse }
        default:
            throw MenuManagementError.invalidResponse
        }
    }
}

private struct RestartBackoff {
    static let delays: [TimeInterval] = [1.0, 2.0, 5.0, 10.0]
    static let stableUptimeThreshold: TimeInterval = 30.0

    private(set) var consecutiveFailures = 0

    mutating func recordStableRun() {
        consecutiveFailures = 0
    }

    mutating func reset() {
        consecutiveFailures = 0
    }

    mutating func nextDelay(uptime: TimeInterval) -> TimeInterval? {
        if uptime >= Self.stableUptimeThreshold {
            consecutiveFailures = 0
        }
        guard consecutiveFailures < Self.delays.count else {
            return nil
        }
        let delay = Self.delays[consecutiveFailures]
        consecutiveFailures += 1
        return delay
    }
}

private func detectPermissionHint(in text: String) -> String? {
    let lower = text.lowercased()
    if lower.contains("operation not permitted") || lower.contains("permission denied") {
        if lower.contains("local network") || lower.contains("no route to host") || lower.contains("host is down") {
            return "macOS blocked local network access. Allow Rustle Sync under System Settings > Privacy & Security > Local Network, then restart the daemon."
        }
        return "macOS blocked folder access. Allow Rustle Sync under System Settings > Privacy & Security > Files & Folders (or Full Disk Access) for Desktop, Documents, Downloads, or Removable Volumes, then restart the daemon."
    }
    return nil
}

private final class BoundedLogWriter {
    let logFile: URL
    let backupFile: URL
    let maxBytes: UInt64
    private let queue = DispatchQueue(label: "io.github.zhongkechen.rustle-sync.log")
    private var handle: FileHandle?
    private var currentSize: UInt64 = 0
    private var recentTail = ""
    private var onPermissionHint: ((String) -> Void)?

    init(logFile: URL, maxBytes: UInt64 = 5 * 1024 * 1024) {
        self.logFile = logFile
        self.backupFile = logFile.appendingPathExtension("1")
        self.maxBytes = maxBytes
    }

    func open(onPermissionHint: ((String) -> Void)? = nil) throws {
        try queue.sync {
            self.onPermissionHint = onPermissionHint
            try openLocked()
        }
    }

    private func openLocked() throws {
        let fm = FileManager.default
        if let attrs = try? fm.attributesOfItem(atPath: logFile.path),
           let size = attrs[.size] as? UInt64,
           size >= maxBytes {
            rotateLocked()
        }
        if !fm.fileExists(atPath: logFile.path) {
            fm.createFile(
                atPath: logFile.path,
                contents: nil,
                attributes: [.posixPermissions: 0o600]
            )
        }
        let opened = try FileHandle(forWritingTo: logFile)
        currentSize = try opened.seekToEnd()
        handle = opened
    }

    private func rotateLocked() {
        try? handle?.close()
        handle = nil
        let fm = FileManager.default
        if fm.fileExists(atPath: backupFile.path) {
            try? fm.removeItem(at: backupFile)
        }
        if fm.fileExists(atPath: logFile.path) {
            try? fm.moveItem(at: logFile, to: backupFile)
        }
        fm.createFile(
            atPath: logFile.path,
            contents: nil,
            attributes: [.posixPermissions: 0o600]
        )
        currentSize = 0
    }

    func append(_ data: Data) {
        guard !data.isEmpty else { return }
        queue.sync {
            if handle == nil {
                try? openLocked()
            }
            if currentSize + UInt64(data.count) > maxBytes {
                rotateLocked()
                handle = try? FileHandle(forWritingTo: logFile)
            }
            if let handle {
                try? handle.write(contentsOf: data)
                currentSize += UInt64(data.count)
            }
            if let chunk = String(data: data, encoding: .utf8), !chunk.isEmpty {
                recentTail = String((recentTail + chunk).suffix(4096))
                if let hint = detectPermissionHint(in: chunk) {
                    let callback = onPermissionHint
                    DispatchQueue.main.async {
                        callback?(hint)
                    }
                }
            }
        }
    }

    func latestPermissionHint() -> String? {
        queue.sync {
            detectPermissionHint(in: recentTail)
        }
    }

    func close() {
        queue.sync {
            try? handle?.close()
            handle = nil
        }
    }
}

private struct LaunchAgentStore {
    let label: String
    let launchAgentsDirectory: URL

    var plistURL: URL {
        launchAgentsDirectory.appendingPathComponent("\(label).plist")
    }

    func isEnabled() -> Bool {
        FileManager.default.fileExists(atPath: plistURL.path)
    }

    func setEnabled(_ enabled: Bool, executablePath: String) throws {
        let fm = FileManager.default
        if enabled {
            try fm.createDirectory(
                at: launchAgentsDirectory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            let plist: [String: Any] = [
                "Label": label,
                "ProgramArguments": [executablePath],
                "RunAtLoad": true,
                "KeepAlive": false,
                "ProcessType": "Interactive",
            ]
            let data = try PropertyListSerialization.data(
                fromPropertyList: plist,
                format: .xml,
                options: 0
            )
            try data.write(to: plistURL, options: .atomic)
            try? fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: plistURL.path)
        } else if fm.fileExists(atPath: plistURL.path) {
            try fm.removeItem(at: plistURL)
        }
    }
}

private final class ReadinessResult: @unchecked Sendable {
    private let lock = NSLock()
    private var ready = false

    func markReady() {
        lock.lock()
        defer { lock.unlock() }
        ready = true
    }

    var isReady: Bool {
        lock.lock()
        defer { lock.unlock() }
        return ready
    }
}

final class RustleSyncAppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    private var statusItem: NSStatusItem!
    private var statusMenuItem: NSMenuItem!
    private var launchAtLoginItem: NSMenuItem!
    private var pauseMenuItem: NSMenuItem!
    private var sharesMenuItem: NSMenuItem!
    private var diagnosticsMenuItem: NSMenuItem!
    private var menuClient: MenuManagementClient?
    private var menuPollTimer: Timer?
    private var menuSnapshot: MenuSnapshot?
    private var menuPolling = false
    private var menuMutating = false
    private var menuTracking = false
    private var menuShareRefreshPending = false
    private var pendingPlaceholderURLs: [URL] = []
    private var daemon: Process?
    private var daemonStartDate: Date?
    private var daemonPipe: Pipe?
    private var activeEndpoint: ManagementEndpoint?
    private var logWriter: BoundedLogWriter?
    private var backoff = RestartBackoff()
    private var pendingRestart: DispatchWorkItem?
    private var stopping = false
    private var manualRestart = false
    private var permissionHintShown = false
    private var sigtermSource: DispatchSourceSignal?
    private var sigintSource: DispatchSourceSignal?
    private var wakeObserver: NSObjectProtocol?

    private var env: [String: String] { ProcessInfo.processInfo.environment }

    private var suppressBrowser: Bool { env["RUSTLE_SYNC_APP_NO_BROWSER"] == "1" }
    private var suppressAlerts: Bool { env["RUSTLE_SYNC_APP_NO_UI_ALERTS"] == "1" }
    private var readyFilePath: String? { env["RUSTLE_SYNC_APP_READY_FILE"] }
    // Optional smoke-test output; contains aggregate state only, not paths,
    // share names, keys, or credentials.
    private var menuStatusFilePath: String? { env["RUSTLE_SYNC_APP_STATUS_FILE"] }

    private var storageDirectory: URL {
        if let override = env["RUSTLE_SYNC_APP_STORAGE_DIR"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Rustle Sync", isDirectory: true)
    }

    private var configFile: URL {
        storageDirectory.appendingPathComponent("config.json")
    }

    private var logDirectory: URL {
        if let override = env["RUSTLE_SYNC_APP_LOG_DIR"], !override.isEmpty {
            return URL(fileURLWithPath: override, isDirectory: true)
        }
        return FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/Rustle Sync", isDirectory: true)
    }

    private var logFile: URL {
        logDirectory.appendingPathComponent("daemon.log")
    }

    private var launchAgentStore: LaunchAgentStore {
        let label = Bundle.main.bundleIdentifier ?? "io.github.zhongkechen.rustle-sync"
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        return LaunchAgentStore(label: label, launchAgentsDirectory: dir)
    }

    private func runDaemonHelper(arguments: [String]) -> Data? {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = daemonBinaryURL
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return process.terminationStatus == 0 && !data.isEmpty ? data : nil
        } catch {
            return nil
        }
    }

    private func dumpSampleConfig() -> Data? {
        runDaemonHelper(arguments: ["serve", "--dump-sample-config"])
    }

    private func managementEndpoint() -> ManagementEndpoint {
        let data: Data?
        if FileManager.default.fileExists(atPath: configFile.path) {
            data = runDaemonHelper(arguments: ["serve", "--config", configFile.path, "--print-config"])
                ?? (try? Data(contentsOf: configFile))
        } else {
            data = nil
        }
        return ManagementEndpoint(config: data, configDirectory: storageDirectory)
    }

    private var webUIURL: URL {
        (activeEndpoint ?? managementEndpoint()).url
    }

    private var daemonBinaryURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/rustle-sync")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if env["RUSTLE_SYNC_APP_ALLOW_MULTI"] != "1",
           let bundleID = Bundle.main.bundleIdentifier {
            let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
            if !others.isEmpty {
                if !suppressBrowser {
                    NSWorkspace.shared.open(webUIURL)
                }
                NSApp.terminate(nil)
                return
            }
        }

        setupSignalHandlers()
        setupWakeObserver()
        setupMenuBar()
        startDaemon(openBrowserOnReady: !suppressBrowser)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openWebUI()
        return false
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        let placeholders = urls.filter {
            $0.isFileURL && $0.pathExtension.lowercased() == "rsls"
        }
        guard !placeholders.isEmpty else { return }
        if let snapshot = menuSnapshot {
            openPlaceholders(placeholders, snapshot: snapshot)
        } else {
            pendingPlaceholderURLs.append(contentsOf: placeholders)
            if daemon == nil || daemon?.isRunning == false {
                startDaemon(openBrowserOnReady: false)
            }
        }
    }

    private func openPlaceholders(_ urls: [URL], snapshot: MenuSnapshot) {
        guard !suppressBrowser else { return }
        let baseURL = (activeEndpoint ?? managementEndpoint()).url
        for url in urls {
            let match = matchingShare(for: url, in: snapshot.folders.folders)
            NSWorkspace.shared.open(placeholderWebUIURL(baseURL: baseURL, match: match))
        }
    }

    private func drainPendingPlaceholders(snapshot: MenuSnapshot?) {
        guard !pendingPlaceholderURLs.isEmpty else { return }
        let urls = pendingPlaceholderURLs
        pendingPlaceholderURLs.removeAll()
        if let snapshot {
            openPlaceholders(urls, snapshot: snapshot)
        } else if !suppressBrowser {
            NSWorkspace.shared.open((activeEndpoint ?? managementEndpoint()).url)
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopping = true
        pendingRestart?.cancel()
        pendingRestart = nil
        if let wakeObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(wakeObserver)
            self.wakeObserver = nil
        }
        stopDaemon()
    }

    private func setupSignalHandlers() {
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)
        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        term.setEventHandler { NSApp.terminate(nil) }
        term.resume()
        sigtermSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intr.setEventHandler { NSApp.terminate(nil) }
        intr.resume()
        sigintSource = intr
    }

    private func setupWakeObserver() {
        wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            self?.handleSystemWake()
        }
    }

    private func handleSystemWake() {
        guard !stopping else { return }
        if let existing = daemon, existing.isRunning {
            if let endpoint = activeEndpoint {
                waitForDaemonReady(process: existing, endpoint: endpoint, openBrowser: false)
            }
            return
        }
        pendingRestart?.cancel()
        pendingRestart = nil
        backoff.reset()
        startDaemon(openBrowserOnReady: false)
    }

    private func setupMenuBar() {
        statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let button = statusItem.button {
            if let image = NSImage(
                systemSymbolName: "arrow.triangle.2.circlepath",
                accessibilityDescription: "Rustle Sync"
            ) {
                image.isTemplate = true
                button.image = image
            } else {
                button.title = "RS"
            }
            button.toolTip = "Rustle Sync"
        }

        let menu = NSMenu()
        // AppKit's automatic validation otherwise re-enables unavailable
        // controls simply because their target responds to the selector.
        menu.autoenablesItems = false
        menu.delegate = self
        statusMenuItem = NSMenuItem(title: "Rustle Sync: Starting…", action: nil, keyEquivalent: "")
        statusMenuItem.isEnabled = false
        menu.addItem(statusMenuItem)
        pauseMenuItem = NSMenuItem(title: "Pause / Resume Sync", action: #selector(toggleGlobalPause), keyEquivalent: "")
        pauseMenuItem.target = self
        pauseMenuItem.isEnabled = false
        menu.addItem(pauseMenuItem)

        sharesMenuItem = NSMenuItem(title: "Shares", action: nil, keyEquivalent: "")
        sharesMenuItem.isEnabled = false
        menu.addItem(sharesMenuItem)

        diagnosticsMenuItem = NSMenuItem(title: "Status & Diagnostics", action: #selector(openDiagnostics), keyEquivalent: "")
        diagnosticsMenuItem.target = self
        menu.addItem(diagnosticsMenuItem)
        menu.addItem(NSMenuItem.separator())

        let openUIItem = NSMenuItem(title: "Open Web UI", action: #selector(openWebUI), keyEquivalent: "o")
        openUIItem.target = self
        menu.addItem(openUIItem)

        let openStorageItem = NSMenuItem(
            title: "Open Storage Folder",
            action: #selector(openStorageFolder),
            keyEquivalent: ""
        )
        openStorageItem.target = self
        menu.addItem(openStorageItem)

        let openLogItem = NSMenuItem(title: "View Daemon Log", action: #selector(openDaemonLog), keyEquivalent: "")
        openLogItem.target = self
        menu.addItem(openLogItem)

        let permissionsItem = NSMenuItem(
            title: "macOS Permissions Help…",
            action: #selector(showPermissionsGuide),
            keyEquivalent: ""
        )
        permissionsItem.target = self
        menu.addItem(permissionsItem)

        menu.addItem(NSMenuItem.separator())

        launchAtLoginItem = NSMenuItem(
            title: "Launch at Login",
            action: #selector(toggleLaunchAtLogin),
            keyEquivalent: ""
        )
        launchAtLoginItem.target = self
        launchAtLoginItem.state = launchAgentStore.isEnabled() ? .on : .off
        menu.addItem(launchAtLoginItem)

        let restartItem = NSMenuItem(title: "Restart Daemon", action: #selector(restartDaemon), keyEquivalent: "r")
        restartItem.target = self
        menu.addItem(restartItem)

        let quitItem = NSMenuItem(title: "Quit Rustle Sync", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        statusItem.menu = menu
    }

    private func ensurePrivateDirectory(_ url: URL) throws {
        try FileManager.default.createDirectory(
            at: url,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    }

    private func startDaemon(openBrowserOnReady: Bool) {
        pendingRestart?.cancel()
        pendingRestart = nil

        if let existing = daemon, existing.isRunning {
            if openBrowserOnReady {
                openWebUI()
            }
            return
        }

        let writer = BoundedLogWriter(logFile: logFile)
        do {
            try ensurePrivateDirectory(storageDirectory)
            try ensurePrivateDirectory(logDirectory)
            ensureDefaultConfigFile(at: configFile) { [weak self] in
                self?.dumpSampleConfig()
            }
            try writer.open { [weak self] hint in
                guard let self, !self.permissionHintShown else { return }
                self.permissionHintShown = true
                self.updateStatus("Rustle Sync: Permission denied")
                self.showPermissionAlert(message: hint)
            }
            logWriter = writer
        } catch {
            updateStatus("Rustle Sync: Storage error")
            showAlert(title: "Could not prepare Rustle Sync directories", message: error.localizedDescription)
            return
        }

        let endpoint = managementEndpoint()
        let pipe = Pipe()
        pipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty {
                handle.readabilityHandler = nil
                return
            }
            writer.append(data)
        }

        let process = Process()
        process.executableURL = daemonBinaryURL
        process.currentDirectoryURL = storageDirectory
        var arguments = [
            "serve",
            "--storage", storageDirectory.path,
        ] + endpoint.arguments
        if FileManager.default.fileExists(atPath: configFile.path) {
            arguments.append(contentsOf: ["--config", configFile.path])
        }
        process.arguments = arguments
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.async {
                guard let self, self.daemon === finished else { return }
                let uptime = self.daemonStartDate.map { Date().timeIntervalSince($0) } ?? 0
                self.stopMenuMonitoring()
                self.cleanupProcessResources()
                self.daemon = nil
                self.daemonStartDate = nil
                self.activeEndpoint = nil

                if self.stopping || self.manualRestart {
                    return
                }

                if finished.terminationStatus == 0 {
                    self.updateStatus("Rustle Sync: Stopped")
                    return
                }

                if let delay = self.backoff.nextDelay(uptime: uptime) {
                    let seconds = Int(delay.rounded())
                    self.updateStatus("Rustle Sync: Exited (\(finished.terminationStatus)), retrying in \(seconds)s…")
                    let work = DispatchWorkItem { [weak self] in
                        guard let self, !self.stopping else { return }
                        self.startDaemon(openBrowserOnReady: false)
                    }
                    self.pendingRestart = work
                    DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: work)
                } else {
                    self.updateStatus("Rustle Sync: Stopped (exit \(finished.terminationStatus))")
                    if let hint = writer.latestPermissionHint() {
                        self.showPermissionAlert(message: hint)
                    } else {
                        self.showAlert(
                            title: "Rustle Sync daemon stopped repeatedly",
                            message: "Exit \(finished.terminationStatus). Automatic restart paused after repeated failures. Check \(self.logFile.path) and choose Restart Daemon to try again."
                        )
                    }
                }
            }
        }

        do {
            try process.run()
            daemon = process
            daemonStartDate = Date()
            daemonPipe = pipe
            activeEndpoint = endpoint
            permissionHintShown = false
            updateStatus("Rustle Sync: Starting…")
            waitForDaemonReady(process: process, endpoint: endpoint, openBrowser: openBrowserOnReady)
        } catch {
            pipe.fileHandleForReading.readabilityHandler = nil
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
            writer.close()
            logWriter = nil
            updateStatus("Rustle Sync: Failed to start")
            showAlert(title: "Failed to start rustle-sync daemon", message: error.localizedDescription)
        }
    }

    private func waitForDaemonReady(process: Process, endpoint: ManagementEndpoint, openBrowser: Bool) {
        let targetURL = endpoint.url
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(10.0)
            // URLSession may consume a Basic challenge before exposing the
            // HTTP response. A matching loopback realm also proves readiness.
            let authReady = ReadinessResult()
            let session = loopbackSession(endpoint: endpoint, timeout: 0.5, onBasicChallenge: { authReady.markReady() })
            defer { session.invalidateAndCancel() }

            while Date() < deadline && process.isRunning {
                let semaphore = DispatchSemaphore(value: 0)
                let result = ReadinessResult()
                let task = session.dataTask(with: targetURL) { data, response, _ in
                    if let http = response as? HTTPURLResponse, http.url == targetURL,
                       isManagementResponse(status: http.statusCode,
                                            challenge: http.value(forHTTPHeaderField: "WWW-Authenticate"),
                                            data: data) {
                        result.markReady()
                    }
                    semaphore.signal()
                }
                task.resume()
                let completed = semaphore.wait(timeout: .now() + 0.6) == .success
                task.cancel()
                if (completed && result.isReady) || authReady.isReady {
                    DispatchQueue.main.async {
                        guard let self, self.daemon === process, process.isRunning else { return }
                        self.updateStatus("Rustle Sync: Running")
                        self.startMenuMonitoring(endpoint: endpoint)
                        if let readyPath = self.readyFilePath, !readyPath.isEmpty {
                            try? "ready\n".write(toFile: readyPath, atomically: true, encoding: .utf8)
                        }
                        if openBrowser {
                            NSWorkspace.shared.open(targetURL)
                        }
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.15)
            }

            DispatchQueue.main.async {
                guard let self, self.daemon === process, process.isRunning else { return }
                self.updateStatus("Rustle Sync: Web UI readiness timed out")
                self.showAlert(title: "Rustle Sync Web UI did not become ready",
                               message: "Check the management address and TLS certificate, and see \(self.logFile.path).")
            }
        }
    }

    private func cleanupProcessResources() {
        if let pipe = daemonPipe {
            pipe.fileHandleForReading.readabilityHandler = nil
            try? pipe.fileHandleForReading.close()
            try? pipe.fileHandleForWriting.close()
            daemonPipe = nil
        }
        logWriter?.close()
        logWriter = nil
    }

    private func stopDaemon() {
        pendingRestart?.cancel()
        pendingRestart = nil
        stopMenuMonitoring()
        guard let process = daemon else {
            cleanupProcessResources()
            return
        }
        if process.isRunning {
            process.terminate()
            let deadline = Date().addingTimeInterval(5.0)
            while process.isRunning && Date() < deadline {
                Thread.sleep(forTimeInterval: 0.05)
            }
            if process.isRunning {
                kill(process.processIdentifier, SIGKILL)
                process.waitUntilExit()
            }
        }
        daemon = nil
        daemonStartDate = nil
        activeEndpoint = nil
        cleanupProcessResources()
    }

    private func updateStatus(_ text: String, symbol: String = "arrow.triangle.2.circlepath") {
        statusMenuItem?.title = text
        if let button = statusItem?.button {
            if let image = NSImage(systemSymbolName: symbol, accessibilityDescription: text) {
                image.isTemplate = true
                button.image = image
            }
            button.toolTip = text
            button.setAccessibilityLabel(text)
        }
    }

    private func startMenuMonitoring(endpoint: ManagementEndpoint) {
        if menuClient != nil {
            pollMenuStatus()
            return
        }
        menuClient = MenuManagementClient(endpoint: endpoint)
        let timer = Timer(timeInterval: 5.0, repeats: true) { [weak self] _ in
            self?.pollMenuStatus()
        }
        menuPollTimer = timer
        RunLoop.main.add(timer, forMode: .common)
        pollMenuStatus()
    }

    private func stopMenuMonitoring() {
        menuPollTimer?.invalidate()
        menuPollTimer = nil
        menuClient?.invalidate()
        menuClient = nil
        menuSnapshot = nil
        menuPolling = false
        menuMutating = false
        menuShareRefreshPending = false
        clearMenuControls()
        writeMenuSmokeStatus("Stopped")
    }

    private func clearMenuControls() {
        pauseMenuItem?.title = "Pause / Resume Sync"
        pauseMenuItem?.isEnabled = false
        sharesMenuItem?.title = "Shares"
        sharesMenuItem?.submenu = nil
        sharesMenuItem?.isEnabled = false
        diagnosticsMenuItem?.title = "Status & Diagnostics"
    }

    private func writeMenuSmokeStatus(_ status: String) {
        if let path = menuStatusFilePath, !path.isEmpty {
            try? (status + "\n").write(toFile: path, atomically: true, encoding: .utf8)
        }
    }

    private func pollMenuStatus() {
        guard let client = menuClient, let process = daemon, process.isRunning,
              !menuPolling, !menuMutating, !stopping else { return }
        menuPolling = true
        client.queue.async { [weak self] in
            let result = Result { try client.snapshot() }
            DispatchQueue.main.async {
                guard let self, self.menuClient === client, !self.stopping else { return }
                self.menuPolling = false
                if !self.menuMutating {
                    self.applyMenuResult(result)
                }
            }
        }
    }

    private func applyMenuResult(_ result: Result<MenuSnapshot, Error>) {
        switch result {
        case .success(let snapshot):
            let previous = menuSnapshot
            menuSnapshot = snapshot
            renderMenuSnapshot(snapshot, previous: previous)
            drainPendingPlaceholders(snapshot: snapshot)
        case .failure(let error):
            menuSnapshot = nil
            menuShareRefreshPending = false
            clearMenuControls()
            let auth = (error as? MenuManagementError) == .authenticationRequired
            let title = auth ? "Authentication required" : "Management unavailable"
            updateStatus("Rustle Sync: \(title)", symbol: auth ? "lock.circle" : "exclamationmark.triangle")
            writeMenuSmokeStatus(title)
            drainPendingPlaceholders(snapshot: nil)
        }
    }

    private func renderMenuSnapshot(_ snapshot: MenuSnapshot, previous: MenuSnapshot?) {
        let state = snapshot.state(previous: previous)
        let count = "\(snapshot.folders.folders.count) active shares · \(snapshot.sharePeerCount) online share-peers"
        updateStatus("Rustle Sync: \(state.rawValue) · \(count)", symbol: state.symbol)
        pauseMenuItem.title = snapshot.client.paused ? "Resume Sync" : "Pause Sync"
        pauseMenuItem.isEnabled = !menuMutating

        let unread = snapshot.unreadAlertCount
        diagnosticsMenuItem.title = unread == 0 ? "Status & Diagnostics" : "Status & Diagnostics (\(unread) unacknowledged)"
        // Replacing a submenu while the user is selecting an item can
        // dismiss it. Keep the aggregate live, then refresh the list when
        // the menu closes. Actions still validate the current snapshot.
        if menuTracking && sharesMenuItem.submenu != nil {
            menuShareRefreshPending = true
        } else {
            rebuildSharesMenu(snapshot, previous: previous)
        }
        writeMenuSmokeStatus(state.rawValue)
    }

    func menuWillOpen(_ menu: NSMenu) {
        menuTracking = true
        pollMenuStatus()
    }

    func menuDidClose(_ menu: NSMenu) {
        menuTracking = false
        if menuShareRefreshPending, let snapshot = menuSnapshot {
            menuShareRefreshPending = false
            rebuildSharesMenu(snapshot, previous: nil)
        }
    }

    private func rebuildSharesMenu(_ snapshot: MenuSnapshot, previous: MenuSnapshot?) {
        let shares = NSMenu()
        shares.autoenablesItems = false
        for folder in snapshot.folders.folders {
            shares.addItem(makeShareMenuItem(folder, disconnected: false, snapshot: snapshot, previous: previous))
        }
        if !snapshot.folders.disconnectedfolders.isEmpty {
            if !snapshot.folders.folders.isEmpty { shares.addItem(.separator()) }
            for folder in snapshot.folders.disconnectedfolders {
                shares.addItem(makeShareMenuItem(folder, disconnected: true, snapshot: snapshot, previous: previous))
            }
        }
        if shares.items.isEmpty {
            let empty = NSMenuItem(title: "No shares configured", action: nil, keyEquivalent: "")
            empty.isEnabled = false
            shares.addItem(empty)
        }
        sharesMenuItem.submenu = shares
        sharesMenuItem.title = "Shares (\(snapshot.folders.folders.count) active)"
        sharesMenuItem.isEnabled = !menuMutating
    }

    private func makeShareMenuItem(
        _ folder: MenuFolder, disconnected: Bool, snapshot: MenuSnapshot, previous: MenuSnapshot?
    ) -> NSMenuItem {
        let state = snapshot.status(for: folder, disconnected: disconnected, previous: previous)
        let unread = snapshot.alerts.alerts.filter { $0.folder == folder.id && !$0.acknowledged }.count
        let alertSuffix = unread == 0 ? "" : " · \(unread) alerts"
        let item = NSMenuItem(title: "\(folder.menuName) · \(state)\(alertSuffix)", action: nil, keyEquivalent: "")
        if disconnected {
            item.isEnabled = false
            return item
        }

        let submenu = NSMenu()
        submenu.autoenablesItems = false
        let details = NSMenuItem(title: "\(folder.onlinepeerscount) online peers", action: nil, keyEquivalent: "")
        details.isEnabled = false
        submenu.addItem(details)
        let open = NSMenuItem(title: "Open Folder in Finder", action: #selector(openShareFolder(_:)), keyEquivalent: "")
        open.target = self
        open.representedObject = folder.id
        open.isEnabled = folder.path?.hasPrefix("/") == true
        submenu.addItem(open)

        let rescan = NSMenuItem(
            title: folder.supportsRescan ? "Rescan" : "Rescan (unavailable for Advanced shares)",
            action: #selector(rescanShare(_:)), keyEquivalent: ""
        )
        rescan.target = self
        rescan.representedObject = folder.id
        rescan.isEnabled = !menuMutating && folder.supportsRescan && !snapshot.client.paused && !folder.paused
        submenu.addItem(rescan)
        item.submenu = submenu
        return item
    }

    private func performMenuAction(_ operation: MenuManagementRequest) {
        guard let client = menuClient, let process = daemon, process.isRunning,
              !menuMutating, menuSnapshot != nil else { return }
        menuMutating = true
        pauseMenuItem.isEnabled = false
        sharesMenuItem.isEnabled = false
        // Any pending poll is already ahead of this mutation on the
        // serial queue. Discard that pre-mutation snapshot and refresh.
        client.queue.async { [weak self] in
            let actionResult = Result { try client.perform(operation) }
            let snapshot = Result { try client.snapshot() }
            DispatchQueue.main.async {
                guard let self, self.menuClient === client, !self.stopping else { return }
                self.menuMutating = false
                self.applyMenuResult(snapshot)
                if case .failure(let error) = actionResult {
                    self.showAlert(title: "Rustle Sync management request did not complete",
                                   message: error.localizedDescription)
                }
            }
        }
    }

    @objc private func toggleGlobalPause() {
        guard let snapshot = menuSnapshot else { return }
        performMenuAction(.pause(!snapshot.client.paused))
    }

    @objc private func rescanShare(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String,
              let snapshot = menuSnapshot, !snapshot.client.paused,
              let folder = snapshot.folders.folders.first(where: { $0.id == id }),
              !folder.paused, folder.supportsRescan else { return }
        performMenuAction(.rescan(id))
    }

    @objc private func openShareFolder(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String,
              let folder = menuSnapshot?.folders.folders.first(where: { $0.id == id }),
              let path = folder.path, path.hasPrefix("/") else { return }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: path, isDirectory: &isDirectory), isDirectory.boolValue else {
            showAlert(title: "Share folder unavailable", message: "The configured folder is not mounted or is inaccessible.")
            return
        }
        NSWorkspace.shared.open(URL(fileURLWithPath: path, isDirectory: true))
    }

    @objc private func openDiagnostics() {
        NSWorkspace.shared.open((activeEndpoint ?? managementEndpoint()).diagnosticsURL)
    }

    private func showAlert(title: String, message: String) {
        guard !suppressAlerts else { return }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = message
        alert.runModal()
    }

    private func showPermissionAlert(message: String) {
        guard !suppressAlerts else { return }
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = "macOS Permission Required"
        alert.informativeText = message
        alert.addButton(withTitle: "Open Privacy Settings")
        alert.addButton(withTitle: "Restart Daemon")
        alert.addButton(withTitle: "Dismiss")
        let response = alert.runModal()
        if response == .alertFirstButtonReturn {
            if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders") {
                NSWorkspace.shared.open(url)
            }
        } else if response == .alertSecondButtonReturn {
            restartDaemon()
        }
    }

    @objc private func openWebUI() {
        NSWorkspace.shared.open(webUIURL)
    }

    @objc private func openStorageFolder() {
        try? ensurePrivateDirectory(storageDirectory)
        NSWorkspace.shared.open(storageDirectory)
    }

    @objc private func openDaemonLog() {
        if FileManager.default.fileExists(atPath: logFile.path) {
            NSWorkspace.shared.open(logFile)
        } else {
            NSWorkspace.shared.open(logDirectory)
        }
    }

    @objc private func showPermissionsGuide() {
        showPermissionAlert(
            message: "To sync Desktop, Documents, Downloads, removable volumes, or discover LAN peers, grant Rustle Sync access in System Settings > Privacy & Security (Files & Folders, Full Disk Access, and Local Network), then restart the daemon. Existing files and sync history are preserved while a folder is inaccessible."
        )
    }

    @objc private func toggleLaunchAtLogin() {
        let store = launchAgentStore
        let nextEnabled = !store.isEnabled()
        guard let executablePath = Bundle.main.executablePath else {
            showAlert(title: "Could not update Launch at Login", message: "Application executable path is unavailable.")
            return
        }
        do {
            try store.setEnabled(nextEnabled, executablePath: executablePath)
            launchAtLoginItem?.state = store.isEnabled() ? .on : .off
        } catch {
            showAlert(title: "Could not update Launch at Login", message: error.localizedDescription)
        }
    }

    @objc private func restartDaemon() {
        manualRestart = true
        backoff.reset()
        updateStatus("Rustle Sync: Restarting…")
        stopDaemon()
        manualRestart = false
        startDaemon(openBrowserOnReady: false)
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }
}

#if LAUNCH_CONFIG_CHECK
private func runLauncherChecks() throws {
    let fallback = ManagementEndpoint(config: nil)
    precondition(fallback.arguments == ["--listen", "0.0.0.0:36481", "--http", "127.0.0.1:8888"])
    precondition(fallback.url.absoluteString == "http://127.0.0.1:8888/gui/")
    let config = Data(#"{"webui":{"listen":"0.0.0.0:19090","force_https":true,"ssl_certificate":"cert.pem"}}"#.utf8)
    let customDir = URL(fileURLWithPath: "/tmp/rustle-test-state", isDirectory: true)
    let custom = ManagementEndpoint(config: config, configDirectory: customDir)
    precondition(custom.arguments == ["--listen", "0.0.0.0:36481", "--http", "127.0.0.1:19090"])
    precondition(custom.url.absoluteString == "https://127.0.0.1:19090/gui/")
    precondition(custom.sslCertificateURL?.path == "/tmp/rustle-test-state/cert.pem")
    let invalid = ManagementEndpoint(config: Data(#"{"webui":{"listen":"localhost:0"}}"#.utf8))
    precondition(invalid.port == 8888)
    let split = ManagementEndpoint(config: Data(#"{"listening_address":"127.0.0.1","listening_port":40000,"webui":{"listen":"[::1]:9999","force_https":true}}"#.utf8))
    precondition(split.arguments == ["--listen", "127.0.0.1:40000", "--http", "[::1]:9999"])
    precondition(split.url.absoluteString == "https://[::1]:9999/gui/")
    precondition(split.normalizedHost == "::1")
    let loopbackAlias = ManagementEndpoint(config: Data(#"{"webui":{"listen":"127.0.0.2:9999"}}"#.utf8))
    precondition(loopbackAlias.url.absoluteString == "http://127.0.0.2:9999/gui/")
    let httpsDefault = ManagementEndpoint(config: Data(#"{"webui":{"force_https":true}}"#.utf8))
    precondition(httpsDefault.url.absoluteString == "https://127.0.0.1:8888/gui/")
    precondition(isManagementResponse(status: 401, challenge: "Basic realm=\"Rustle Sync\"", data: nil))
    precondition(!isManagementResponse(status: 401, challenge: "Basic realm=\"Other\"", data: nil))
    precondition(!isManagementResponse(status: 403, challenge: nil, data: nil))
    precondition(!isManagementResponse(status: 200, challenge: nil, data: Data("Other service".utf8)))
    precondition(isManagementResponse(status: 200, challenge: nil, data: Data("<title>Rustle Sync</title><script src='/gui/app.js'></script>".utf8)))
    precondition(isManagementResponse(status: 200, challenge: nil, data: Data("<title>Rustle Sync</title><form action='/gui/login'></form>".utf8)))

    precondition(split.diagnosticsURL.absoluteString == "https://[::1]:9999/gui/#diagnostics")
    let pauseRequest = try MenuManagementRequest.pause(true).makeRequest(endpoint: custom)
    precondition(pauseRequest.url?.absoluteString == "https://127.0.0.1:19090/api/v2/client")
    precondition(pauseRequest.httpMethod == "PATCH")
    precondition(pauseRequest.httpBody == Data(#"{"paused":true}"#.utf8))
    precondition(pauseRequest.value(forHTTPHeaderField: "Content-Type") == "application/json")
    let resumeRequest = try MenuManagementRequest.pause(false).makeRequest(endpoint: split)
    precondition(resumeRequest.url?.absoluteString == "https://[::1]:9999/api/v2/client")
    precondition(resumeRequest.httpBody == Data(#"{"paused":false}"#.utf8))
    let rescanRequest = try MenuManagementRequest.rescan("fixture_123").makeRequest(endpoint: fallback)
    precondition(rescanRequest.url?.path == "/api/v2/folders/fixture_123/rescan")
    precondition(rescanRequest.httpMethod == "POST")
    for id in ["", "../client", "abc%2Fdef", "a?b", "https://example.com", "a.b"] {
        precondition((try? MenuManagementRequest.rescan(id).makeRequest(endpoint: fallback)) == nil)
    }

    let requestURL = pauseRequest.url!
    func response(status: Int, url: URL? = nil) -> HTTPURLResponse {
        HTTPURLResponse(url: url ?? requestURL, statusCode: status, httpVersion: "HTTP/1.1",
                        headerFields: ["Content-Type": "application/json"])!
    }
    func expectError(_ expected: MenuManagementError, _ action: () throws -> Void) {
        do {
            try action()
            preconditionFailure("Expected management failure")
        } catch {
            precondition((error as? MenuManagementError) == expected)
        }
    }
    let validData = Data(#"{"status":200,"data":{"paused":true}}"#.utf8)
    let decoded = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: validData,
                                         response: response(status: 200), error: nil)
    precondition(decoded.paused)
    expectError(.authenticationRequired) {
        _ = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: nil,
                                   response: response(status: 401), error: nil)
    }
    expectError(.unreachable) {
        _ = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: nil,
                                   response: nil, error: URLError(.cannotConnectToHost))
    }
    expectError(.http(503)) {
        _ = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: nil,
                                   response: response(status: 503), error: nil)
    }
    expectError(.invalidResponse) {
        _ = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: validData,
                                   response: response(status: 200, url: URL(string: "https://example.com")!), error: nil)
    }
    expectError(.invalidResponse) {
        _ = try decodeMenuResponse(MenuClientStatus.self, expectedURL: requestURL, data: Data("{}".utf8),
                                   response: response(status: 200), error: nil)
    }

    let folderFixture = #"""
    {"folders":[{"id":"1","name":"Share One","path":"/tmp/one","secrettype":"D","paused":false,"onlinepeerscount":3,"lastsync":10,"error":0},
    {"id":"2","name":"Share Two","path":"/tmp/two","secrettype":"advanced","paused":true,"onlinepeerscount":0,"lastsync":0,"error":0}],
    "disconnectedfolders":[{"id":"3","name":"Unmounted","path":null,"secrettype":"F","paused":false,"onlinepeerscount":0,"lastsync":0,"error":0}]}
    """#
    let folders = try JSONDecoder().decode(MenuFolders.self, from: Data(folderFixture.utf8))
    let alerts = try JSONDecoder().decode(MenuAlerts.self, from: Data(#"{"alerts":[{"folder":"1","acknowledged":false},{"folder":"2","acknowledged":true}]}"#.utf8))
    func snapshot(paused: Bool = false, up: UInt64 = 0, folderOverride: MenuFolders? = nil) -> MenuSnapshot {
        MenuSnapshot(client: MenuClientStatus(paused: paused), folders: folderOverride ?? folders, alerts: alerts,
                     session: MenuSession(total_transferred: MenuTransferTotals(up: up, down: 0)))
    }
    let idle = snapshot()
    precondition(idle.sharePeerCount == 3 && idle.unreadAlertCount == 1)
    precondition(idle.state(previous: nil) == .checking)
    precondition(idle.state(previous: idle) == .idle)
    precondition(snapshot(up: 23).state(previous: idle) == .syncing)
    precondition(snapshot(paused: true, up: 23).state(previous: idle) == .paused)
    precondition(idle.status(for: folders.folders[1], disconnected: false, previous: idle) == "Paused")
    precondition(!folders.folders[1].supportsRescan)
    precondition(idle.status(for: folders.disconnectedfolders[0], disconnected: true, previous: idle) == "Disconnected")
    let failed = try JSONDecoder().decode(MenuFolders.self, from: Data(folderFixture.replacingOccurrences(of: "\"error\":0", with: "\"error\":\"Disk unavailable\"").utf8))
    precondition(snapshot(folderOverride: failed).state(previous: idle) == .error)

    let samplePEM = Data("-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n".utf8)
    precondition(parsePEMCertificates(data: samplePEM) == [Data([1, 2, 3, 4])])
    precondition(parsePEMCertificates(data: Data("not a cert".utf8)).isEmpty)

    var checkBackoff = RestartBackoff()
    precondition(checkBackoff.nextDelay(uptime: 1.0) == 1.0)
    precondition(checkBackoff.nextDelay(uptime: 1.0) == 2.0)
    precondition(checkBackoff.nextDelay(uptime: 1.0) == 5.0)
    precondition(checkBackoff.nextDelay(uptime: 1.0) == 10.0)
    precondition(checkBackoff.nextDelay(uptime: 1.0) == nil)
    precondition(checkBackoff.nextDelay(uptime: 45.0) == 1.0)

    precondition(detectPermissionHint(in: "ERROR: Operation not permitted") != nil)
    precondition(detectPermissionHint(in: "INFO: Sync complete") == nil)

    let checkTemp = FileManager.default.temporaryDirectory
        .appendingPathComponent("rustle-launcher-check-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: checkTemp, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: checkTemp) }

    let agentStore = LaunchAgentStore(label: "io.github.zhongkechen.rustle-sync.test", launchAgentsDirectory: checkTemp)
    precondition(!agentStore.isEnabled())
    try agentStore.setEnabled(true, executablePath: "/Applications/Rustle Sync.app/Contents/MacOS/RustleSync")
    precondition(agentStore.isEnabled())
    try agentStore.setEnabled(false, executablePath: "/Applications/Rustle Sync.app/Contents/MacOS/RustleSync")
    precondition(!agentStore.isEnabled())

    let checkLog = checkTemp.appendingPathComponent("daemon.log")
    let rotator = BoundedLogWriter(logFile: checkLog, maxBytes: 32)
    try rotator.open()
    rotator.append(Data(repeating: 65, count: 24))
    rotator.append(Data(repeating: 66, count: 24))
    rotator.close()
    precondition(FileManager.default.fileExists(atPath: checkLog.path))
    precondition(FileManager.default.fileExists(atPath: rotator.backupFile.path))
    let activeLogData = try Data(contentsOf: checkLog)
    let backupLogData = try Data(contentsOf: rotator.backupFile)
    precondition(activeLogData.count == 24)
    precondition(backupLogData.count == 24)

    let defaultConfigURL = checkTemp.appendingPathComponent("config.json")
    ensureDefaultConfigFile(at: defaultConfigURL) { Data("// sample\n{}\n".utf8) }
    let createdConfig = try Data(contentsOf: defaultConfigURL)
    precondition(createdConfig == Data("// sample\n{}\n".utf8))
    ensureDefaultConfigFile(at: defaultConfigURL) { Data("// overwrite\n".utf8) }
    let preservedConfig = try Data(contentsOf: defaultConfigURL)
    precondition(preservedConfig == Data("// sample\n{}\n".utf8))

    let rootShare = checkTemp.appendingPathComponent("share-root", isDirectory: true)
    let nestedShare = rootShare.appendingPathComponent("subshare", isDirectory: true)
    try FileManager.default.createDirectory(at: nestedShare, withIntermediateDirectories: true)
    let rootFolderJSON = Data("""
    {"id":"root-id","name":"Root","path":"\(rootShare.path)","secrettype":"rw","paused":false,"onlinepeerscount":0,"lastsync":0,"error":0}
    """.utf8)
    let nestedFolderJSON = Data("""
    {"id":"nested-id","name":"Nested","path":"\(nestedShare.path)","secrettype":"rw","paused":false,"onlinepeerscount":0,"lastsync":0,"error":0}
    """.utf8)
    let rootFolder = try JSONDecoder().decode(MenuFolder.self, from: rootFolderJSON)
    let nestedFolder = try JSONDecoder().decode(MenuFolder.self, from: nestedFolderJSON)
    let topPlaceholder = rootShare.appendingPathComponent("reports/budget.pdf.rsls")
    let topMatch = matchingShare(for: topPlaceholder, in: [rootFolder, nestedFolder])
    precondition(topMatch?.folder.id == "root-id")
    precondition(topMatch?.relativePath == "reports/budget.pdf")
    let nestedPlaceholder = nestedShare.appendingPathComponent("notes.txt.rsls")
    let nestedMatch = matchingShare(for: nestedPlaceholder, in: [rootFolder, nestedFolder])
    precondition(nestedMatch?.folder.id == "nested-id")
    precondition(nestedMatch?.relativePath == "notes.txt")
    precondition(matchingShare(for: rootShare.appendingPathComponent("plain.txt"), in: [rootFolder]) == nil)
    precondition(matchingShare(for: checkTemp.appendingPathComponent("outside.rsls"), in: [rootFolder]) == nil)
    let placeholderURL = placeholderWebUIURL(baseURL: URL(string: "http://127.0.0.1:8888/gui/")!, match: topMatch)
    precondition(placeholderURL.absoluteString == "http://127.0.0.1:8888/gui/#folder=root-id&file=reports/budget.pdf")
    let unmatchedURL = placeholderWebUIURL(baseURL: URL(string: "http://127.0.0.1:8888/gui/")!, match: nil)
    precondition(unmatchedURL.absoluteString == "http://127.0.0.1:8888/gui/")
}

private func runLiveMenuChecks(configURL: URL, statusURL: URL) throws {
    let endpoint = ManagementEndpoint(config: try Data(contentsOf: configURL), configDirectory: configURL.deletingLastPathComponent())
    let client = MenuManagementClient(endpoint: endpoint)
    defer { client.invalidate() }
    func waitForStatus(_ expected: String) throws {
        let deadline = Date().addingTimeInterval(15)
        while Date() < deadline {
            if let actual = try? String(contentsOf: statusURL, encoding: .utf8),
               actual.trimmingCharacters(in: .whitespacesAndNewlines) == expected { return }
            Thread.sleep(forTimeInterval: 0.1)
        }
        throw MenuManagementError.invalidResponse
    }
    let initial = try client.snapshot()
    precondition(initial.folders.folders.count == 1)
    precondition(!initial.client.paused)
    try waitForStatus("Idle")
    try client.perform(.pause(true))
    let paused = try client.snapshot()
    precondition(paused.client.paused)
    try waitForStatus("Paused")
    try client.perform(.pause(false))
    let resumed = try client.snapshot()
    precondition(!resumed.client.paused)
    try waitForStatus("Idle")
    try client.perform(.rescan(initial.folders.folders[0].id))
    print("Live menu management checks passed")
}

if CommandLine.arguments.count == 4 && CommandLine.arguments[1] == "--live-menu-check" {
    try runLiveMenuChecks(configURL: URL(fileURLWithPath: CommandLine.arguments[2]),
                          statusURL: URL(fileURLWithPath: CommandLine.arguments[3]))
} else {
    try runLauncherChecks()
}
#else
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = RustleSyncAppDelegate()
app.delegate = delegate
app.run()
#endif
