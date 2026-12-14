import SwiftUI

@main
struct AuthyMigratorApp: App {
    init() {
        // Hidden headless verification mode: `AuthyMigrator --selftest`
        if CommandLine.arguments.contains("--selftest") {
            exit(SelfTest.run() ? 0 : 1)
        }
        // Hidden headless proxy smoke test: `AuthyMigrator --proxytest`
        if let idx = CommandLine.arguments.firstIndex(of: "--proxytest"),
           idx + 1 < CommandLine.arguments.count,
           let secs = Int(CommandLine.arguments[idx + 1]) {
            DispatchQueue.global().async {
                do {
                    let ca = try CertificateAuthority.loadOrCreate()
                    let proxy = MitmProxy(port: 8080, ca: ca)
                    proxy.onLog = { print("[proxy] \($0)") }
                    try proxy.start()
                    print("PROXY LISTENING on 8080")
                    Thread.sleep(forTimeInterval: TimeInterval(secs))
                    exit(0)
                } catch {
                    print("PROXY FAILED: \(error)")
                    exit(1)
                }
            }
        }
    }

    var body: some Scene {
        WindowGroup {
            WizardView()
                .frame(minWidth: 640, minHeight: 560)
        }
        .windowStyle(.titleBar)
    }
}