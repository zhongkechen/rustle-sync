// SPDX-License-Identifier: MPL-2.0

import Cocoa
import Darwin
import Security

private func stripJSONComments(from data: Data) -> Data? {
    let bytes = [UInt8](data)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count)
    var i = 0
    var quoted = false
    while i < bytes.count {
        let byte = bytes[i]
        let next: UInt8? = (i + 1 < bytes.count) ? bytes[i + 1] : nil
        if quoted && byte == 0x5C, let escaped = next { // backslash escape inside string
            out.append(byte)
            out.append(escaped)
            i += 2
            continue
        }
        if byte == 0x22 { // '"'
            quoted.toggle()
            out.append(byte)
            i += 1
            continue
        }
        if !quoted && byte == 0x2F && next == 0x2F { // '//'
            while i < bytes.count && bytes[i] != 0x0A {
                i += 1
            }
            out.append(0x20)
            continue
        }
        if !quoted && byte == 0x2F && next == 0x2A { // '/*'
            i += 2
            var closed = false
            while i + 1 < bytes.count {
                if bytes[i] == 0x2A && bytes[i + 1] == 0x2F {
                    i += 2
                    closed = true
                    break
                }
                i += 1
            }
            if !closed {
                return nil
            }
            out.append(0x20)
            continue
        }
        out.append(byte)
        i += 1
    }
    return Data(out)
}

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
        let stripped = config.flatMap { stripJSONComments(from: $0) }
        let json = stripped.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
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

private final class PinnedLoopbackSessionDelegate: NSObject, URLSessionDelegate {
    private let expectedHost: String
    private let pinnedCertificates: [Data]

    init(expectedHost: String, pinnedCertificates: [Data]) {
        self.expectedHost = expectedHost
        self.pinnedCertificates = pinnedCertificates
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

        var trustError: CFError?
        if SecTrustEvaluateWithError(trust, &trustError) {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let host = challenge.protectionSpace.host
        let isExpectedHost = host == expectedHost || (expectedHost == "::1" && host == "[::1]")
        if isExpectedHost,
           !pinnedCertificates.isEmpty,
           let leafDER = leafCertificateDER(from: trust),
           pinnedCertificates.contains(leafDER) {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }

        completionHandler(.cancelAuthenticationChallenge, nil)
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

final class RustleSyncAppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusMenuItem: NSMenuItem!
    private var launchAtLoginItem: NSMenuItem!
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

    private func dumpSampleConfig() -> Data? {
        let process = Process()
        let pipe = Pipe()
        process.executableURL = daemonBinaryURL
        process.arguments = ["serve", "--dump-sample-config"]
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

    private func managementEndpoint() -> ManagementEndpoint {
        ManagementEndpoint(config: try? Data(contentsOf: configFile), configDirectory: storageDirectory)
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
        statusMenuItem = NSMenuItem(title: "Rustle Sync: Starting…", action: nil, keyEquivalent: "")
        statusMenuItem.isEnabled = false
        menu.addItem(statusMenuItem)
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
        let pinnedCerts: [Data]
        if endpoint.https, let certURL = endpoint.sslCertificateURL, let raw = try? Data(contentsOf: certURL) {
            pinnedCerts = parsePEMCertificates(data: raw)
        } else {
            pinnedCerts = []
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(10.0)
            let sessionConfig = URLSessionConfiguration.ephemeral
            sessionConfig.timeoutIntervalForRequest = 0.5
            let delegate = endpoint.https
                ? PinnedLoopbackSessionDelegate(
                    expectedHost: endpoint.normalizedHost,
                    pinnedCertificates: pinnedCerts
                )
                : nil
            let session = URLSession(configuration: sessionConfig, delegate: delegate, delegateQueue: nil)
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
                if completed && result.isReady {
                    DispatchQueue.main.async {
                        guard let self, self.daemon === process, process.isRunning else { return }
                        self.updateStatus("Rustle Sync: Running")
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

    private func updateStatus(_ text: String) {
        statusMenuItem?.title = text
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

    let commented = Data("""
    // top comment
    {
      /* block comment */
      "listening_port": 40001,
      "sync_conf_url": "https://config.example.com/sync.conf",
      "webui": {
        "listen": "127.0.0.1:9123", // trailing comment
        "force_https": true
      }
    }
    """.utf8)
    let parsedCommented = ManagementEndpoint(config: commented)
    precondition(parsedCommented.peerBind == "0.0.0.0:40001")
    precondition(parsedCommented.port == 9123)
    precondition(parsedCommented.https)
    precondition(stripJSONComments(from: Data("/* unterminated".utf8)) == nil)

    let defaultConfigURL = checkTemp.appendingPathComponent("config.json")
    ensureDefaultConfigFile(at: defaultConfigURL) { Data("// sample\n{}\n".utf8) }
    let createdConfig = try Data(contentsOf: defaultConfigURL)
    precondition(createdConfig == Data("// sample\n{}\n".utf8))
    ensureDefaultConfigFile(at: defaultConfigURL) { Data("// overwrite\n".utf8) }
    let preservedConfig = try Data(contentsOf: defaultConfigURL)
    precondition(preservedConfig == Data("// sample\n{}\n".utf8))
}

try runLauncherChecks()
#else
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = RustleSyncAppDelegate()
app.delegate = delegate
app.run()
#endif
