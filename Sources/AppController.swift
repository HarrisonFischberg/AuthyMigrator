import Foundation
import SwiftUI

/// Drives the wizard: welcome → capturing → password → decrypting → done → cleaned up.
@MainActor
final class AppController: ObservableObject {

    enum Phase: Equatable { case welcome, capturing, unlock, decrypting, done, cleaned }

    /// A token that could not be decrypted and is therefore missing from the export.
    struct FailedToken: Identifiable {
        let id: String
        let name: String
        let reason: String
    }

    @Published var phase: Phase = .welcome
    @Published var logLines: [String] = []
    /// Tokens captured from Authy that are still encrypted.
    @Published var capturedTokens: [AuthyToken] = []
    /// Tokens whose seed has been decrypted. These exist in memory only.
    @Published var decryptedTokens: [AuthyToken] = []
    @Published var failedTokens: [FailedToken] = []
    @Published var backupPassword: String = ""
    @Published var statusMessage: String = ""
    @Published var macIP: String = "…"
    @Published var caFingerprint: String = ""
    @Published var savedCaptureCount: Int = 0
    /// Every export file written in this session that has not been deleted yet. Each holds
    /// the secrets in plain text, so the app keeps offering to delete them.
    @Published var exportedFiles: [URL] = []
    @Published var exportFormat: ExportFormat = .applePasswords
    @Published var duplicateCount: Int = 0

    /// The iPhone on a cable, once found. Only used in cable mode (`--cable`).
    @Published var usbLink: SystemInfo.USBLink? = nil

    /// Capture runs over the local network by default: the iPhone and the Mac are on the same
    /// Wi-Fi, and the proxy serves only the first device that connects. Launching the app with
    /// `--cable` listens on the iPhone's USB link instead. (`--wifi` is still accepted and is
    /// simply the default.)
    let allowWiFi = !CommandLine.arguments.contains("--cable")

    let proxyPort: UInt16 = 8080
    private(set) var ca: CertificateAuthority!
    private var proxy: MitmProxy?

    init() {
        if DemoShots.isActive {
            // Screenshot mode: sample data only. No certificate, no saved capture, no proxy.
            macIP = DemoShots.sampleAddress
            caFingerprint = DemoShots.sampleFingerprint
            return
        }
        Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let ca = try CertificateAuthority.loadOrCreate()
                let fingerprint = ca.sha256Fingerprint
                await MainActor.run {
                    self?.ca = ca
                    self?.caFingerprint = fingerprint
                }
            } catch {
                await MainActor.run { self?.pushLog("CA error: \(error.localizedDescription)") }
            }
        }
        if allowWiFi {
            // Looked up once, off the main thread: it shells out to `route` and `ipconfig`.
            Task.detached(priority: .utility) { [weak self] in
                let address = SystemInfo.localIPAddress() ?? "127.0.0.1"
                await MainActor.run { self?.macIP = address }
            }
        }
        savedCaptureCount = readSavedCaptures().count
    }

    /// Looks for the iPhone on the cable and updates the address shown in the instructions.
    /// The welcome screen calls this every couple of seconds.
    func refreshLink() async {
        guard !allowWiFi else { return }
        let link = await Task.detached(priority: .utility) { SystemInfo.iPhoneUSBLink() }.value
        if link != usbLink { usbLink = link }
        let shown = link?.macAddress ?? "…"
        if shown != macIP { macIP = shown }
    }

    // MARK: Capture flow

    func startCapturing() {
        guard ca != nil else {
            statusMessage = "Still generating the certificate — try again in a moment."
            return
        }
        var bindAddress: UInt32 = 0
        var onlyClient: UInt32? = nil
        if !allowWiFi {
            guard let link = SystemInfo.iPhoneUSBLink(),
                  let macAddress = MitmProxy.parseIPv4(link.macAddress),
                  let phoneAddress = MitmProxy.parseIPv4(link.phoneAddress) else {
                usbLink = nil
                macIP = "…"
                statusMessage = "No iPhone found on a cable. Plug the iPhone into this Mac, turn on Settings → Personal Hotspot → Allow Others to Join, tap Trust if the phone asks, then try again."
                return
            }
            usbLink = link
            macIP = link.macAddress
            bindAddress = macAddress
            onlyClient = phoneAddress
        }

        self.proxy?.stop()
        let proxy = MitmProxy(port: proxyPort, ca: ca, bindAddress: bindAddress, onlyClient: onlyClient)
        self.proxy = proxy

        // The proxy calls back from its own threads; hop to the main actor before touching state.
        proxy.onLog = { [weak self] message in
            Task { @MainActor [weak self] in self?.pushLog(message) }
        }
        proxy.onTokens = { [weak self] tokens in
            guard !tokens.isEmpty else { return }
            Task { @MainActor [weak self] in
                for token in tokens { self?.merge(token: token) }
            }
        }

        do {
            try proxy.start()
            statusMessage = ""
            phase = .capturing
            if let link = usbLink, !allowWiFi {
                pushLog("Listening on the cable only (\(link.macAddress):\(proxyPort)). Only the iPhone at \(link.phoneAddress) is served.")
            } else {
                pushLog("Listening on \(macIP):\(proxyPort). The first device to connect is paired; make sure it is your iPhone.")
            }
            pushLog("Test the link first: open https://api.authy.com in Safari on the iPhone. A line ending in \"GET / -> 200\" should appear here.")
            pushLog("Then sign in to Authy on the iPhone (reinstall it if it is already signed in). Tokens arrive at sign-in.")
        } catch {
            self.proxy = nil
            statusMessage = "Could not start the proxy on port \(proxyPort): \(error.localizedDescription)"
            pushLog(statusMessage)
        }
    }

    func stopCapturing() {
        proxy?.stop()
        proxy = nil
        persistCaptures()
        if capturedTokens.isEmpty {
            phase = decryptedTokens.isEmpty ? .welcome : .done
            statusMessage = "Capture stopped. No new tokens were seen — check that the iPhone's proxy points at this Mac. Authy sends the token list only when it signs in, so delete and reinstall Authy, then sign in while capture is running."
        } else {
            statusMessage = ""
            phase = .unlock
        }
    }

    private func merge(token: AuthyToken) {
        if let index = capturedTokens.firstIndex(where: { $0.uniqueID == token.uniqueID }) {
            // Authy re-sends a token after a backup-password change; the newest copy is the
            // one the current password decrypts.
            capturedTokens[index] = token
        } else {
            capturedTokens.append(token)
            pushLog("Captured: \(token.displayName)")
        }
        persistCaptures()
    }

    // MARK: Decrypt flow

    func decrypt() {
        guard phase == .unlock, !backupPassword.isEmpty else { return }
        phase = .decrypting
        let password = backupPassword
        let tokens = capturedTokens
        Task.detached(priority: .userInitiated) { [weak self] in
            var successes: [AuthyToken] = []
            var failures: [FailedToken] = []
            var stillEncrypted: [AuthyToken] = []
            for token in tokens {
                do {
                    var copy = token
                    copy.seed = try Decryptor.decrypt(token, backupPassword: password)
                    successes.append(copy)
                } catch {
                    let reason = (error as? DecryptError)?.shortReason ?? "could not be decrypted"
                    failures.append(FailedToken(id: token.uniqueID, name: token.displayName, reason: reason))
                    stillEncrypted.append(token)
                }
            }
            let decrypted = successes
            let failed = failures
            let remaining = stillEncrypted
            await MainActor.run {
                guard let self, self.phase == .decrypting else { return }
                self.finishDecrypt(decrypted: decrypted, failed: failed, remaining: remaining)
            }
        }
    }

    private func finishDecrypt(decrypted: [AuthyToken], failed: [FailedToken], remaining: [AuthyToken]) {
        if decrypted.isEmpty && !failed.isEmpty {
            statusMessage = decryptedTokens.isEmpty
                ? "Every token failed to decrypt — that usually means the backup password is wrong."
                : "That password did not unlock any of the remaining tokens."
            phase = .unlock
            return
        }
        for token in decrypted {
            if let index = decryptedTokens.firstIndex(where: { $0.uniqueID == token.uniqueID }) {
                decryptedTokens[index] = token
            } else {
                decryptedTokens.append(token)
            }
        }
        capturedTokens = remaining
        failedTokens = failed
        backupPassword = ""          // not needed again; do not keep it for the life of the app
        statusMessage = ""
        phase = .done
    }

    /// Tokens encrypted under an older backup password fail with the current one. This goes
    /// back to the password prompt for just those.
    func retryFailed() {
        guard !capturedTokens.isEmpty else { return }
        backupPassword = ""
        statusMessage = "Enter the backup password these \(capturedTokens.count) token(s) were saved under (often an older one)."
        phase = .unlock
    }

    func resumeCapturing() {
        backupPassword = ""
        startCapturing()
    }

    // MARK: Export flow

    func exportFile() {
        guard !decryptedTokens.isEmpty else { statusMessage = "Nothing to export yet."; return }
        let format = exportFormat
        if let result = Exporter.savePanel(tokens: decryptedTokens, format: format) {
            if !exportedFiles.contains(result.url) { exportedFiles.append(result.url) }
            duplicateCount = result.summary.duplicateCount
            let next = format.isTested
                ? "Import it into Passwords, then delete it."
                : "This format is untested: check the result in the other app, then delete the file."
            statusMessage = "Saved \(result.url.lastPathComponent) with \(result.summary.rowCount) code(s). \(next)"
            NSWorkspace.shared.activateFileViewerSelecting([result.url])
        }
    }

    func deleteExportedFile(_ url: URL) {
        SecureStore.wipeAndDelete(url)
        exportedFiles.removeAll { $0 == url }
        statusMessage = "Deleted \(url.lastPathComponent)."
    }

    /// Ends the migration on this Mac: stops the proxy, forgets every secret held in memory,
    /// and removes the captured backup and the CA key from disk. The exported CSV is left
    /// alone here; it has its own delete button because the user may still be importing it.
    func finishAndCleanUp() {
        proxy?.stop()
        proxy = nil
        backupPassword = ""
        capturedTokens = []
        decryptedTokens = []
        failedTokens = []
        logLines = []
        duplicateCount = 0
        SecureStore.wipeAndDelete(capturesURL)
        CertificateAuthority.deleteFromDisk()
        ca = nil
        caFingerprint = ""
        savedCaptureCount = 0
        statusMessage = ""
        phase = .cleaned
    }

    // MARK: Persistence (encrypted captures only, so a restart does not force a recapture)

    private var capturesURL: URL {
        SecureStore.directory.appendingPathComponent("captures.json")
    }

    private func readSavedCaptures() -> [AuthyToken] {
        guard let data = try? Data(contentsOf: capturesURL),
              let tokens = try? JSONDecoder().decode([AuthyToken].self, from: data) else { return [] }
        return tokens
    }

    /// Saves every captured token in its encrypted form. Decrypted seeds are stripped first,
    /// so plaintext secrets never reach this file.
    private func persistCaptures() {
        var byID: [String: AuthyToken] = [:]
        var order: [String] = []
        for token in decryptedTokens + capturedTokens {
            var encrypted = token
            encrypted.seed = nil
            if byID[token.uniqueID] == nil { order.append(token.uniqueID) }
            byID[token.uniqueID] = encrypted
        }
        let tokens = order.compactMap { byID[$0] }
        guard !tokens.isEmpty else { return }
        if let data = try? JSONEncoder().encode(tokens) {
            SecureStore.writePrivate(data, to: capturesURL)
            savedCaptureCount = tokens.count
        }
    }

    func loadPreviousCaptures() {
        let tokens = readSavedCaptures()
        guard !tokens.isEmpty else { savedCaptureCount = 0; return }
        capturedTokens = tokens.map { token in
            var encrypted = token
            encrypted.seed = nil
            return encrypted
        }
        decryptedTokens = []
        failedTokens = []
        statusMessage = ""
        phase = .unlock
        pushLog("Loaded \(tokens.count) previously captured token(s).")
    }

    // MARK: Misc

    func pushLog(_ line: String) {
        logLines.append(line)
        if logLines.count > 200 { logLines.removeFirst(logLines.count - 200) }
    }
}
