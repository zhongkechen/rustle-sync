// SPDX-License-Identifier: MPL-2.0

import Cocoa
import Darwin

final class RustleSyncAppDelegate: NSObject, NSApplicationDelegate {
    private var statusItem: NSStatusItem!
    private var statusMenuItem: NSMenuItem!
    private var daemon: Process?
    private var logHandle: FileHandle?
    private var stopping = false
    private var sigtermSource: DispatchSourceSignal?
    private var sigintSource: DispatchSourceSignal?

    private let httpHost = "127.0.0.1"
    private let httpPort = 8888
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

    private var webUIURL: URL {
        if let custom = customWebUIURL() {
            return custom
        }
        return URL(string: "http://\(httpHost):\(httpPort)/gui/")!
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

    private func customWebUIURL() -> URL? {
        guard let data = try? Data(contentsOf: configFile),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let webui = json["webui"] as? [String: Any],
              let listen = webui["listen"] as? String,
              !listen.isEmpty
        else {
            return nil
        }
        let scheme = (webui["force_https"] as? Bool == true) ? "https" : "http"
        let hostPort = listen.hasPrefix("0.0.0.0:")
            ? "127.0.0.1:" + listen.dropFirst("0.0.0.0:".count)
            : listen
        return URL(string: "\(scheme)://\(hostPort)/gui/")
    }

    private func startDaemon(openBrowserOnReady: Bool) {
        if let existing = daemon, existing.isRunning {
            updateStatus("Rustle Sync: Running")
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

        let process = Process()
        process.executableURL = daemonBinaryURL
        var arguments = [
            "serve",
            "--storage", storageDirectory.path,
            "--listen", listenAddress,
            "--http", "\(httpHost):\(httpPort)",
        ]
        if FileManager.default.fileExists(atPath: configFile.path) {
            arguments.append(contentsOf: ["--config", configFile.path])
        }
        process.arguments = arguments
        process.standardOutput = logHandle
        process.standardError = logHandle
        process.standardInput = FileHandle.nullDevice
        process.terminationHandler = { [weak self] finished in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if self.daemon === finished {
                    self.daemon = nil
                }
                if !self.stopping {
                    self.updateStatus("Rustle Sync: Stopped (exit \(finished.terminationStatus))")
                }
            }
        }

        do {
            try process.run()
            daemon = process
            updateStatus("Rustle Sync: Starting…")
            waitForDaemonReady(process: process, openBrowser: openBrowserOnReady)
        } catch {
            updateStatus("Rustle Sync: Failed to start")
            showAlert(title: "Failed to start rustle-sync daemon", message: error.localizedDescription)
        }
    }

    private func waitForDaemonReady(process: Process, openBrowser: Bool) {
        let targetURL = webUIURL
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(10.0)
            let sessionConfig = URLSessionConfiguration.ephemeral
            sessionConfig.timeoutIntervalForRequest = 0.5
            let session = URLSession(configuration: sessionConfig)

            while Date() < deadline && process.isRunning {
                let semaphore = DispatchSemaphore(value: 0)
                var ready = false
                let task = session.dataTask(with: targetURL) { _, response, _ in
                    if let http = response as? HTTPURLResponse,
                       (200..<500).contains(http.statusCode)
                    {
                        ready = true
                    }
                    semaphore.signal()
                }
                task.resume()
                _ = semaphore.wait(timeout: .now() + 0.6)
                if ready {
                    DispatchQueue.main.async {
                        self?.updateStatus("Rustle Sync: Running")
                        if openBrowser {
                            NSWorkspace.shared.open(targetURL)
                        }
                    }
                    return
                }
                Thread.sleep(forTimeInterval: 0.15)
            }

            DispatchQueue.main.async {
                guard let self = self else { return }
                if process.isRunning {
                    self.updateStatus("Rustle Sync: Running")
                    if openBrowser {
                        NSWorkspace.shared.open(targetURL)
                    }
                }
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

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = RustleSyncAppDelegate()
app.delegate = delegate
app.run()
