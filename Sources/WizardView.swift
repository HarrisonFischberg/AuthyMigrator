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
        }
    }
}

// MARK: - Welcome

private struct WelcomeStep: View {
    @ObservedObject var controller: AppController

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                step("Set your iPhone's Wi-Fi proxy to this Mac", systemImage: "wifi")
                    .overlay(alignment: .topTrailing) { ipBadge }

                Text("""
                Settings → Wi-Fi → tap the ⓘ next to your network → \
                Configure Proxy → Manual. Server: \(controller.macIP)   Port: 8080, then Save.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                step("Trust this Mac's certificate on the iPhone", systemImage: "checkmark.shield")
                Text("""
                On the iPhone (proxy still enabled), open http://\(controller.macIP):8080 in Safari and \
                tap the profile to download it. Then Settings → Profile Downloaded → Install, and enable \
                full trust under Settings → General → About → Certificate Trust Settings.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                step("Open Authy on the iPhone", systemImage: "phone.fill")
                Text("""
                Unlock Authy and let it finish syncing your tokens (pull to refresh in the tokens list). \
                If some tokens are missing, changing your Authy backup password on the phone forces a \
                full re-upload — run capture again afterwards.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                step("Come back here and decrypt", systemImage: "lock.open")
                Text("""
                Your backup password never leaves the phone; you'll type it into this app once so \
                your seeds can be decrypted locally. Everything stays on this Mac.
                """)
                    .font(.callout).foregroundStyle(.secondary)
                    .padding(.leading, 34)

                Button {
                    controller.startCapturing()
                } label: {
                    Label("Start Capturing", systemImage: "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .padding(.top, 6)
            }
            .padding(20)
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
                Text("Listening on port \(controller.proxyPort) — open Authy on your iPhone now.")
                    .font(.callout)
                Spacer()
            }
            .padding(.horizontal, 16).padding(.top, 12)

            if controller.capturedTokens.isEmpty {
                VStack(spacing: 8) {
                    ProgressView().controlSize(.small)
                    Text("Waiting for Authy traffic…").foregroundStyle(.secondary)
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

            Button("Back to capture") { controller.phase = .capturing; controller.startCapturing() }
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

    private var okCount: Int { controller.decryptResults.filter { $0.seed != nil }.count }

    var body: some View {
        VStack(spacing: 14) {
            Spacer()
            Image(systemName: "checkmark.seal.fill")
                .font(.system(size: 40)).foregroundStyle(.green)
            Text("\(okCount) code\(okCount == 1 ? "" : "s") ready to import")
                .font(.title3.bold())

            if okCount < controller.decryptResults.count {
                Text("\(controller.decryptResults.count - okCount) token(s) couldn't be decrypted and will be skipped.")
                    .foregroundStyle(.orange).font(.callout)
            }

            Button {
                controller.exportCSV()
            } label: {
                Label("Export CSV…", systemImage: "square.and.arrow.up")
                    .frame(maxWidth: .infinity)
            }
            .controlSize(.large)
            .keyboardShortcut(.defaultAction)

            GroupBox {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Import into Apple Passwords").font(.headline)
                    Text("1. Open the exported file in Numbers (or any editor) and double-check a code or two.")
                    Text("2. In the Passwords app: File → Export/Import… is for iCloud; on Mac use System Settings isn't needed — instead open the CSV, select all rows, copy, then in Passwords choose Edit → Paste New Passwords (or drag the CSV onto the Passwords window).")
                    Text("3. On iPhone/iPad: Settings → Apps → Passwords → Import from Mac, or just let iCloud sync the codes.")
                }
                .font(.callout)
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
            }

            Spacer()
        }
        .padding(24)
    }
}