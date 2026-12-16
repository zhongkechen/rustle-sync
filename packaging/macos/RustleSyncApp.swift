// SPDX-License-Identifier: MPL-2.0

import Cocoa
import Darwin

private struct ManagementEndpoint {
    let port: Int
    let https: Bool

    init(config: Data?) {
        let json = config.flatMap { (try? JSONSerialization.jsonObject(with: $0)) as? [String: Any] }
        let web = json?["webui"] as? [String: Any]
        let listen = web?["listen"] as? String
        let parsed = listen.flatMap { URLComponents(string: "http://\($0)")?.port }
        port = parsed.flatMap { (1...65535).contains($0) ? $0 : nil } ?? 8888
        https = web?["force_https"] as? Bool == true
    }

    // Do not expose the menu bar app's management endpoint off loopback.
    var bind: String { "127.0.0.1:\(port)" }
    var url: URL { URL(string: "\(https ? "https" : "http")://\(bind)/gui/")! }
    var arguments: [String] { ["--http", bind] }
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
    private var daemon: Process?
    private var activeEndpoint: ManagementEndpoint?
    private var logHandle: FileHandle?
    private var stopping = false
    private var sigtermSource: DispatchSourceSignal?
    private var sigintSource: DispatchSourceSignal?

    private let listenAddress = "0.0.0.0:36481"

    private var storageDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/Rustle Sync", isDirectory: true)
    }

    private var configFile: URL {
        storageDirectory.appendingPathComponent("config.json")
    }

    private var logDirectory: URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Logs/Rustle Sync", isDirectory: true)
    }

    private var logFile: URL {
        logDirectory.appendingPathComponent("daemon.log")
    }

    private func managementEndpoint() -> ManagementEndpoint {
        ManagementEndpoint(config: try? Data(contentsOf: configFile))
    }

    private var webUIURL: URL {
        (activeEndpoint ?? managementEndpoint()).url
    }

    private var daemonBinaryURL: URL {
        Bundle.main.bundleURL
            .appendingPathComponent("Contents/MacOS/rustle-sync")
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        if let bundleID = Bundle.main.bundleIdentifier {
            let others = NSRunningApplication.runningApplications(withBundleIdentifier: bundleID)
                .filter { $0.processIdentifier != ProcessInfo.processInfo.processIdentifier }
            if !others.isEmpty {
                NSWorkspace.shared.open(webUIURL)
                NSApp.terminate(nil)
                return
            }
        }

        setupSignalHandlers()
        setupMenuBar()
        startDaemon(openBrowserOnReady: true)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openWebUI()
        return false
    }

    func applicationWillTerminate(_ notification: Notification) {
        stopping = true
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

        menu.addItem(NSMenuItem.separator())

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
        if let existing = daemon, existing.isRunning {
            if openBrowserOnReady {
                openWebUI()
            }
            return
        }

        do {
            try ensurePrivateDirectory(storageDirectory)
            try ensurePrivateDirectory(logDirectory)
            if !FileManager.default.fileExists(atPath: logFile.path) {
                FileManager.default.createFile(
                    atPath: logFile.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
            }
            let handle = try FileHandle(forWritingTo: logFile)
            try handle.seekToEnd()
            logHandle = handle
        } catch {
            updateStatus("Rustle Sync: Storage error")
            showAlert(title: "Could not prepare Rustle Sync directories", message: error.localizedDescription)
            return
        }

        let endpoint = managementEndpoint()
        let process = Process()
        process.executableURL = daemonBinaryURL
        var arguments = [
            "serve",
            "--storage", storageDirectory.path,
            "--listen", listenAddress,
        ] + endpoint.arguments
        if FileManager.default.fileExists(atPath: configFile.path) {
            arguments.append(contentsOf: ["--config", configFile.path])
        }
        process.arguments = arguments
        process.standardOutput = logHandle
        process.standardError = logHandle
        process.standardInput = FileHandle.nullDevice
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.async {
                guard let self = self, self.daemon === finished else { return }
                self.daemon = nil
                self.activeEndpoint = nil
                if !self.stopping {
                    self.updateStatus("Rustle Sync: Stopped (exit \(finished.terminationStatus))")
                }
            }
        }

        do {
            try process.run()
            daemon = process
            activeEndpoint = endpoint
            updateStatus("Rustle Sync: Starting…")
            waitForDaemonReady(process: process, targetURL: endpoint.url, openBrowser: openBrowserOnReady)
        } catch {
            updateStatus("Rustle Sync: Failed to start")
            showAlert(title: "Failed to start rustle-sync daemon", message: error.localizedDescription)
        }
    }

    private func waitForDaemonReady(process: Process, targetURL: URL, openBrowser: Bool) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(10.0)
            let sessionConfig = URLSessionConfiguration.ephemeral
            sessionConfig.timeoutIntervalForRequest = 0.5
            let session = URLSession(configuration: sessionConfig)
            defer { session.invalidateAndCancel() }

            while Date() < deadline && process.isRunning {
                let semaphore = DispatchSemaphore(value: 0)
                let result = ReadinessResult()
                let task = session.dataTask(with: targetURL) { _, response, _ in
                    if let http = response as? HTTPURLResponse,
                       (200..<400).contains(http.statusCode) || [401, 403].contains(http.statusCode)
                    {
                        result.markReady()
                    }
                    semaphore.signal()
                }
                task.resume()
                let completed = semaphore.wait(timeout: .now() + 0.6) == .success
                task.cancel()
                if completed && result.isReady {
                    DispatchQueue.main.async {
                        guard let self = self, self.daemon === process, process.isRunning else { return }
                        self.updateStatus("Rustle Sync: Running")
                        if openBrowser {
                            NSWorkspace.shared.open(targetURL)
                        }
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.15)
            }

            DispatchQueue.main.async {
                guard let self = self, self.daemon === process, process.isRunning else { return }
                self.updateStatus("Rustle Sync: Web UI not ready")
            }
        }
    }

    private func stopDaemon() {
        guard let process = daemon else { return }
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
        activeEndpoint = nil
        try? logHandle?.close()
        logHandle = nil
    }

    private func updateStatus(_ text: String) {
        statusMenuItem?.title = text
    }

    private func showAlert(title: String, message: String) {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = title
        alert.informativeText = message
        alert.runModal()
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

    @objc private func restartDaemon() {
        updateStatus("Rustle Sync: Restarting…")
        stopDaemon()
        startDaemon(openBrowserOnReady: false)
    }

    @objc private func quitApp() {
        NSApp.terminate(nil)
    }
}

#if LAUNCH_CONFIG_CHECK
private let fallback = ManagementEndpoint(config: nil)
precondition(fallback.arguments == ["--http", "127.0.0.1:8888"])
precondition(fallback.url.absoluteString == "http://127.0.0.1:8888/gui/")
let config = Data(#"{"webui":{"listen":"0.0.0.0:19090","force_https":true}}"#.utf8)
private let custom = ManagementEndpoint(config: config)
precondition(custom.arguments == ["--http", "127.0.0.1:19090"])
precondition(custom.url.absoluteString == "https://127.0.0.1:19090/gui/")
private let invalid = ManagementEndpoint(config: Data(#"{"webui":{"listen":"localhost:0"}}"#.utf8))
precondition(invalid.port == 8888)
#else
let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = RustleSyncAppDelegate()
app.delegate = delegate
app.run()
#endif
