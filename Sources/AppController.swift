import Foundation
import SwiftUI

/// Drives the wizard: welcome → capturing → password → decrypting → done.
@MainActor
final class AppController: ObservableObject {

    enum Phase: Equatable { case welcome, capturing, unlock, decrypting, done }

    @Published var phase: Phase = .welcome
    @Published var logLines: [String] = []
    @Published var capturedTokens: [AuthyToken] = []
    @Published var backupPassword: String = ""
    @Published var decryptResults: [(token: AuthyToken, seed: String?)] = []
    @Published var statusMessage: String = ""

    let proxyPort: UInt16 = 8080
    private(set) var ca: CertificateAuthority!
    private var proxy: MitmProxy?

    init() {
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let ca = try CertificateAuthority.loadOrCreate()
                await MainActor.run { self?.ca = ca }
            } catch {
                await MainActor.run { self?.pushLog("CA error: \(error.localizedDescription)") }
            }
        }
    }

    var macIP: String { SystemInfo.localIPAddress() ?? "127.0.0.1" }

    // MARK: Capture flow

    func startCapturing() {
        guard ca != nil else { pushLog("Still generating certificate… one moment."); return }
        let proxy = MitmProxy(port: proxyPort, ca: ca)
        self.proxy = proxy

        proxy.onLog = { [weak self] message in self?.pushLog(message) }
        proxy.onTokens = { [weak self] tokens in
            guard !tokens.isEmpty else { return }
            Task { @MainActor [weak self] in
                for token in tokens { self?.merge(token: token) }
            }
        }

        do {
            try proxy.start()
            phase = .capturing
            pushLog("Open Authy on your iPhone now — it will sync through this Mac.")
        } catch {
            pushLog("Could not start proxy: \(error.localizedDescription)")
        }
    }

    func stopCapturing() {
        proxy?.stop()
        persistCaptures()
        if capturedTokens.isEmpty {
            statusMessage = "No tokens seen yet. Make sure the iPhone proxy points at this Mac and Authy has finished syncing, then try again."
        } else {
            phase = .unlock
        }
    }

    private func merge(token: AuthyToken) {
        guard !capturedTokens.contains(where: { $0.uniqueID == token.uniqueID }) else { return }
        capturedTokens.append(token)
        pushLog("Captured: \(token.displayName)")
    }

    // MARK: Decrypt flow

    func decrypt() {
        phase = .decrypting
        let password = backupPassword
        let tokens = capturedTokens
        Task.detached(priority: .userInitiated) { [weak self] in
            var results: [(AuthyToken, String?)] = []
            for token in tokens {
                do {
                    let seed = try Decryptor.decrypt(token, backupPassword: password)
                    results.append((token, seed))
                } catch {
                    results.append((token, nil))
                }
            }
            await MainActor.run {
                guard let self, self.phase == .decrypting else { return }
                let successes = results.filter { $0.1 != nil }.count
                if successes == 0 && !results.isEmpty {
                    self.statusMessage = "Every token failed to decrypt — that usually means the backup password is wrong."
                    self.phase = .unlock
                    return
                }
                var withSeeds: [AuthyToken] = []
                for (token, seed) in results where seed != nil {
                    var copy = token
                    copy.seed = seed
                    withSeeds.append(copy)
                }
                self.decryptResults = results.map { ($0.0, $0.1) }
                self.capturedTokens = withSeeds
                self.phase = .done
            }
        }
    }

    // MARK: Export flow

    func exportCSV() {
        let tokens = capturedTokens
        guard !tokens.isEmpty else { statusMessage = "Nothing to export yet."; return }
        if let url = Exporter.savePanel(tokens: tokens) {
            statusMessage = "Saved \(url.lastPathComponent). In Apple Passwords: select entries → ⋯ → Copy, or import the CSV."
            NSWorkspace.shared.activateFileViewerSelecting([url])
        }
    }

    // MARK: Persistence (so a wrong password doesn't force recapture)

    private var capturesURL: URL {
        let dir = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("AuthyMigrator", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("captures.json")
    }

    private func persistCaptures() {
        guard !capturedTokens.isEmpty else { return }
        let encoder = JSONEncoder()
        if let data = try? encoder.encode(capturedTokens) {
            try? data.write(to: capturesURL, options: .atomic)
        }
    }

    func loadPreviousCapturesIfNeeded() {
        guard capturedTokens.isEmpty, let data = try? Data(contentsOf: capturesURL),
              let tokens = try? JSONDecoder().decode([AuthyToken].self, from: data), !tokens.isEmpty else { return }
        capturedTokens = tokens
        phase = .unlock
        pushLog("Loaded \(tokens.count) previously captured token(s).")
    }

    // MARK: Misc

    func pushLog(_ line: String) {
        logLines.append(line)
        if logLines.count > 200 { logLines.removeFirst(logLines.count - 200) }
    }
}