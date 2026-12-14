import SwiftUI

struct WizardView: View {
    @StateObject private var controller = AppController()

    var body: some View {
        VStack(spacing: 0) {
            header
                .padding(.vertical, 14)
            Divider()
            content
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            if !controller.statusMessage.isEmpty {
                Divider()
                HStack {
                    Image(systemName: "info.circle")
                        .foregroundStyle(.secondary)
                    Text(controller.statusMessage)
                        .font(.callout)
                        .foregroundStyle(.secondary)
                    Spacer()
                }
                .padding(10)
            }
        }
        .task {
            if DemoShots.isActive { await DemoShots.run(controller) }
        }
    }

    private var header: some View {
        VStack(spacing: 4) {
            Image(systemName: "key.horizontal.2.circle.fill")
                .font(.system(size: 36))
                .foregroundStyle(.tint)
            Text("Authy Migrator")
                .font(.title2.bold())
            Text("Move your Authy codes into Apple Passwords — no typing.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch controller.phase {
        case .welcome:  WelcomeStep(controller: controller)
        case .capturing: CapturingStep(controller: controller)
        case .unlock:   UnlockStep(controller: controller)
        case .decrypting: DecryptingStep()
        case .done:     DoneStep(controller: controller)
        case .cleaned:  CleanedStep(controller: controller)
        }
    }
}

// MARK: - Welcome

private struct WelcomeStep: View {
    @ObservedObject var controller: AppController

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack(alignment: .firstTextBaseline) {
                    step(controller.allowWiFi ? "Set your iPhone's Wi-Fi proxy to this Mac"
                                              : "Connect your iPhone to this Mac with a cable",
                         systemImage: controller.allowWiFi ? "wifi" : "cable.connector")
                    Spacer(minLength: 12)
                    ipBadge
                }

                connectionInstructions
                    .padding(.leading, 34)

                step("Trust this Mac's certificate on the iPhone", systemImage: "checkmark.shield")
                certificateInstructions
                    .padding(.leading, 34)

                step("Sign in to Authy on the iPhone", systemImage: "phone.fill")
                Text("""
                Authy sends your tokens only when it signs in; opening or refreshing the app is \
                not enough. Delete Authy from the iPhone, reinstall it and sign in again while \
                capture is running. Before you delete it, make sure you know your Authy backup \
                password and can receive the sign-in text or call. Leave the backup password \
                unchanged while the proxy is on: changing it rewrites your whole cloud backup.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                step("Come back here and decrypt", systemImage: "lock.open")
                Text("""
                You'll type your Authy backup password into this app once so your seeds can be \
                decrypted here. The password and the decrypted seeds stay on this Mac.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                startButtons
                    .padding(.top, 6)
            }
            .padding(20)
        }
        .task {
            // Keep looking for the iPhone on the cable while this screen is showing.
            while !Task.isCancelled {
                await controller.refreshLink()
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    @ViewBuilder
    private var connectionInstructions: some View {
        if controller.allowWiFi {
            Text("""
            Put the iPhone on the same Wi-Fi as this Mac, on a network you trust such as your \
            home Wi-Fi. Turn off iCloud Private Relay and any VPN on the iPhone for now. Then \
            Settings → Wi-Fi → tap the ⓘ next to your network → Configure Proxy → Manual. \
            Server: \(controller.macIP)   Port: 8080, then Save. Click Start Capturing below \
            before you continue: the certificate page in the next step is served by the proxy.
            """)
                .font(.callout).foregroundStyle(.secondary)
        } else {
            VStack(alignment: .leading, spacing: 6) {
                Text("""
                1. Plug the iPhone into this Mac and tap Trust if the phone asks.
                2. On the iPhone, turn on Settings → Personal Hotspot → Allow Others to Join. \
                That is what gives the cable a network link.
                3. Settings → Wi-Fi → tap the ⓘ next to the network you are joined to → \
                Configure Proxy → Manual. Server: \(controller.macIP)   Port: 8080, then Save.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                Text(controller.usbLink == nil
                     ? "Waiting for the iPhone on a cable…"
                     : "iPhone found on the cable. The proxy will listen on this link only, so nothing on Wi-Fi can reach it.")
                    .font(.callout)
                    .foregroundStyle(controller.usbLink == nil ? Color.orange : Color.green)
            }
        }
    }

    private var certificateInstructions: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("""
            On the iPhone (proxy still enabled), open http://\(controller.macIP):8080 in Safari and \
            tap the profile to download it. Then Settings → Profile Downloaded → Install, and enable \
            full trust under Settings → General → About → Certificate Trust Settings.
            """)
                .font(.callout).foregroundStyle(.secondary)
            if !controller.caFingerprint.isEmpty {
                Text("""
                Before you enable full trust, open the profile's details on the iPhone and check \
                that the certificate's SHA-256 fingerprint matches this one. If it differs, do not trust it.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                Text(controller.caFingerprint)
                    .font(.system(size: 11, design: .monospaced))
                    .textSelection(.enabled)
            }
        }
    }

    private var startButtons: some View {
        VStack(spacing: 8) {
            Button {
                controller.startCapturing()
            } label: {
                Label("Start Capturing", systemImage: "play.fill")
                    .frame(maxWidth: .infinity)
            }
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)

            if controller.savedCaptureCount > 0 {
                Button("Use the \(controller.savedCaptureCount) token(s) captured earlier") {
                    controller.loadPreviousCaptures()
                }
                .buttonStyle(.plain).foregroundStyle(.secondary)
            }
        }
    }

    private var ipBadge: some View {
        Text(controller.macIP)
            .font(.system(.body, design: .monospaced))
            .padding(.horizontal, 8).padding(.vertical, 3)
            .background(RoundedRectangle(cornerRadius: 6).fill(Color.accentColor.opacity(0.15)))
    }

    private func step(_ title: String, systemImage: String) -> some View {
        Label(title, systemImage: systemImage)
            .font(.headline)
    }
}

// MARK: - Capturing

private struct CapturingStep: View {
    @ObservedObject var controller: AppController

    var body: some View {
        VStack(spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(.green)
                    .frame(width: 9, height: 9)
                Text("Listening on port \(String(controller.proxyPort)). Sign in to Authy on your iPhone now.")
                    .font(.callout)
                Spacer()
                // The log holds host names, request paths and token names, never secrets.
                Button("Copy Log") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(controller.logLines.joined(separator: "\n"), forType: .string)
                }
                .controlSize(.small)
            }
            .padding(.horizontal, 16).padding(.top, 12)

            if controller.capturedTokens.isEmpty {
                VStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Waiting for Authy traffic…").foregroundStyle(.secondary)
                    Button("Stop Capturing") { controller.stopCapturing() }
                }
                .frame(maxWidth: .infinity)
                Spacer()
            } else {
                List(controller.capturedTokens, id: \.uniqueID) { token in
                    Label(token.displayName, systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.primary)
                }

                HStack {
                    Text("\(controller.capturedTokens.count) token\(controller.capturedTokens.count == 1 ? "" : "s") captured")
                        .font(.callout).foregroundStyle(.secondary)
                    Spacer()
                    Button("Stop & Decrypt") { controller.stopCapturing() }
                        .keyboardShortcut(.defaultAction)
                }
                .padding(12)
            }

            Divider()
            ScrollViewReader { _ in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        ForEach(Array(controller.logLines.enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(.tertiary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                    .padding(8)
                }
                .frame(height: 90)
            }
        }
    }
}

// MARK: - Unlock

private struct UnlockStep: View {
    @ObservedObject var controller: AppController
    @FocusState private var focused: Bool

    var body: some View {
        VStack(spacing: 16) {
            Spacer()
            Image(systemName: "key.fill").font(.system(size: 34)).foregroundStyle(.tint)
            Text("Enter your Authy backup password")
                .font(.title3.bold())
            Text("It's the password you set inside Authy (Settings → Backup). It is used only on this Mac to decrypt \(controller.capturedTokens.count) token\(controller.capturedTokens.count == 1 ? "" : "s").")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)

            SecureField("Backup password", text: $controller.backupPassword)
                .textFieldStyle(.roundedBorder)
                .frame(maxWidth: 320)
                .focused($focused)
                .onSubmit { controller.decrypt() }

            Button("Decrypt & Continue") { controller.decrypt() }
                .controlSize(.large)
                .disabled(controller.backupPassword.isEmpty)
                .keyboardShortcut(.defaultAction)

            Button("Back to capture") { controller.resumeCapturing() }
                .buttonStyle(.plain).foregroundStyle(.secondary)
            Spacer()
        }
        .padding(24)
        .onAppear { focused = true }
    }
}

// MARK: - Decrypting

private struct DecryptingStep: View {
    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            ProgressView()
            Text("Decrypting your tokens…").foregroundStyle(.secondary)
            Spacer()
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

// MARK: - Done

private struct DoneStep: View {
    @ObservedObject var controller: AppController

    private var okCount: Int { controller.decryptedTokens.count }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 40)).foregroundStyle(.green)
                Text("\(okCount) code\(okCount == 1 ? "" : "s") ready to import")
                    .font(.title3.bold())

                if !controller.failedTokens.isEmpty {
                    failedTokensBox
                }

                exportButtons

                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Import into Apple Passwords").font(.headline)
                        Text("1. On this Mac (macOS 15 or later), open the Passwords app and choose File → Import Passwords from File…, then pick the exported CSV. Import is offered on the Mac only; the codes then sync to your iPhone through iCloud Keychain.")
                        Text("2. Each row becomes a new entry with its verification code. Open two or three of them and check that the code matches the one Authy shows.")
                        Text("3. Do not open the CSV in a spreadsheet app, and delete it as soon as the import is confirmed.")
                        Text("4. Keep Authy installed until every code you rely on has been checked in Passwords.")
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                Button {
                    controller.finishAndCleanUp()
                } label: {
                    Label("Finish & Clean Up", systemImage: "lock.shield")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.large)
                Text("Clears the decrypted codes from memory and removes the captured backup and this Mac's certificate key from disk.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .padding(24)
        }
    }

    private var failedTokensBox: some View {
        GroupBox {
            VStack(alignment: .leading, spacing: 4) {
                Text("\(controller.failedTokens.count) token(s) are not in the export:")
                    .font(.callout.bold())
                    .foregroundStyle(.orange)
                ForEach(controller.failedTokens) { failed in
                    Text("• \(failed.name) — \(failed.reason)")
                        .font(.callout)
                }
                Text("Tokens saved under an older backup password need that password. Do not remove Authy while any code you need is listed here.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button("Try another backup password for these") { controller.retryFailed() }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private var exportButtons: some View {
        VStack(spacing: 8) {
            Picker("Export for", selection: $controller.exportFormat) {
                ForEach(ExportFormat.allCases) { format in
                    Text(format.menuTitle).tag(format)
                }
            }
            .pickerStyle(.menu)

            Button {
                controller.exportFile()
            } label: {
                Label(controller.exportFormat.buttonTitle, systemImage: "square.and.arrow.up")
                    .frame(maxWidth: .infinity)
            }
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)
            .disabled(okCount == 0)

            if !controller.exportFormat.isTested {
                Text("Untested format. Only the Apple Passwords CSV has been confirmed with a real import. This file follows the other app's published import format, but check every code after importing and keep Authy until you have.")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
                Text(controller.exportFormat.importHint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }

            if controller.duplicateCount > 0 {
                Text("\(controller.duplicateCount) entr\(controller.duplicateCount == 1 ? "y shares" : "ies share") a secret with another entry. Both are exported and the duplicate is marked in its Notes.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            ForEach(controller.exportedFiles, id: \.self) { file in
                Button(role: .destructive) {
                    controller.deleteExportedFile(file)
                } label: {
                    Label("Delete \(file.lastPathComponent)", systemImage: "trash")
                        .frame(maxWidth: .infinity)
                }
            }
            if !controller.exportedFiles.isEmpty {
                Text("Each exported file holds every secret in plain text. Delete it once the import is confirmed.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

// MARK: - Cleaned up

private struct CleanedStep: View {
    @ObservedObject var controller: AppController

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 40)).foregroundStyle(.green)
                Text("This Mac is cleaned up")
                    .font(.title3.bold())
                Text("The decrypted codes, the captured backup and the certificate key are gone from this Mac. Finish on the iPhone:")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)

                GroupBox {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("1. Settings → Wi-Fi → ⓘ next to your network → Configure Proxy → Off.")
                        Text("2. Settings → General → About → Certificate Trust Settings → switch off AuthyMigrator Root CA.")
                        Text("3. Settings → General → VPN & Device Management → AuthyMigrator Root CA → Remove Profile.")
                        Text("4. Open Authy once more and confirm it still shows all your tokens.")
                    }
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                ForEach(controller.exportedFiles, id: \.self) { file in
                    Button(role: .destructive) {
                        controller.deleteExportedFile(file)
                    } label: {
                        Label("Delete \(file.lastPathComponent)", systemImage: "trash")
                            .frame(maxWidth: .infinity)
                    }
                }
                if !controller.exportedFiles.isEmpty {
                    Text("Exported files are still on disk and hold every secret in plain text.")
                        .font(.caption)
                        .foregroundStyle(.orange)
                }

                Text("To run another migration, quit and reopen the app. It will create a new certificate, which the iPhone has to trust again.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(24)
        }
    }
}
