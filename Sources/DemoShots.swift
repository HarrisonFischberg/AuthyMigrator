import AppKit
import SwiftUI

/// `AuthyMigrator --demo-shots <folder>` walks the wizard through each of its screens with
/// made-up sample data and saves a PNG of each one, for the README.
///
/// In this mode the app starts no proxy, creates no certificate and reads no saved capture:
/// `AppController.init` returns before any of that when `isActive` is true. Every name,
/// address and fingerprint shown is invented below.
enum DemoShots {
    static let outputDirectory: URL? = {
        let arguments = CommandLine.arguments
        guard let index = arguments.firstIndex(of: "--demo-shots"), index + 1 < arguments.count else {
            return nil
        }
        return URL(fileURLWithPath: arguments[index + 1], isDirectory: true)
    }()

    static var isActive: Bool { outputDirectory != nil }

    static let sampleAddress = "192.168.1.20"
    static let sampleFingerprint =
        "4A:1F:9C:02:B7:5E:D3:68:0A:C4:71:EE:15:8B:39:F0:6D:A2:57:CB:90:3E:84:1D:F6:2A:B1:05:7C:E9:43:D8"

    private static let sampleAccounts: [(issuer: String, account: String)] = [
        ("GitHub", "alex@example.com"),
        ("Google", "alex@example.com"),
        ("Amazon", "alex@example.com"),
        ("Dropbox", "alex@example.com"),
        ("Slack", "alex@example.org"),
        ("Cloudflare", "alex@example.org"),
    ]

    private static func sampleTokens() -> [AuthyToken] {
        sampleAccounts.enumerated().map { index, entry in
            AuthyToken(
                accountType: entry.issuer.lowercased(),
                name: entry.issuer,
                issuer: entry.issuer,
                digits: 6,
                uniqueID: "demo-\(index)",
                encryptedSeedB64: "",
                salt: "",
                kdfIterations: 1000,
                uniqueIVHex: nil,
                originalName: "\(entry.issuer):\(entry.account)"
            )
        }
    }

    @MainActor
    static func run(_ controller: AppController) async {
        guard let directory = outputDirectory else { return }
        try? FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        NSApp.activate(ignoringOtherApps: true)
        await pause(1.5)

        let tokens = sampleTokens()

        controller.phase = .welcome
        await shoot("1-welcome", height: 660, into: directory)

        controller.capturedTokens = tokens
        controller.logLines = [
            "Listening on \(sampleAddress):8080. The first device to connect is paired; make sure it is your iPhone.",
            "Paired with 192.168.1.42. Other devices are ignored until capture restarts.",
            "GET / -> 200, 0 token(s)",
            "GET /json/users/000000/authenticator_tokens -> 200, \(tokens.count) token(s)",
        ] + tokens.map { "Captured: \($0.displayName)" }
        controller.phase = .capturing
        await shoot("2-capturing", height: 600, into: directory)

        controller.phase = .unlock
        await shoot("3-unlock", height: 560, into: directory)

        controller.capturedTokens = []
        controller.decryptedTokens = tokens
        controller.phase = .done
        await shoot("4-export", height: 640, into: directory)

        controller.decryptedTokens = []
        controller.phase = .cleaned
        await shoot("5-cleaned", height: 560, into: directory)

        exit(0)
    }

    @MainActor
    private static func pause(_ seconds: Double) async {
        try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
    }

    @MainActor
    private static func shoot(_ name: String, height: CGFloat, into directory: URL) async {
        guard let window = NSApp.windows.first(where: { $0.contentView != nil }) else {
            print("demo-shots: no window to capture for \(name)")
            return
        }
        window.setContentSize(NSSize(width: 680, height: height))
        window.makeKeyAndOrderFront(nil)
        await pause(1.0)
        let url = directory.appendingPathComponent("\(name).png")
        try? FileManager.default.removeItem(at: url)

        if let image = windowImage(of: window), let png = NSBitmapImageRep(cgImage: image).representation(using: .png, properties: [:]) {
            do {
                try png.write(to: url)
                print("demo-shots: wrote \(url.lastPathComponent) (\(image.width)x\(image.height), window capture)")
                return
            } catch {
                print("demo-shots: could not write \(name): \(error.localizedDescription)")
            }
        }
        // Fallback: the system screenshot tool. macOS may ask to allow screen recording
        // for the app this was launched from (Terminal).
        let tool = Process()
        tool.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
        tool.arguments = ["-x", "-l", String(window.windowNumber), url.path]
        try? tool.run()
        tool.waitUntilExit()
        let made = FileManager.default.fileExists(atPath: url.path)
        print("demo-shots: \(made ? "wrote" : "could not capture") \(url.lastPathComponent) (screencapture)")
    }

    /// A picture of one of this app's own windows, exactly as it is on screen. The function
    /// is looked up by name because current SDKs no longer declare it; it returns nil if the
    /// system no longer provides it, and the caller falls back to `screencapture`.
    @MainActor
    private static func windowImage(of window: NSWindow) -> CGImage? {
        typealias CreateImage = @convention(c) (CGRect, UInt32, UInt32, UInt32) -> Unmanaged<CGImage>?
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "CGWindowListCreateImage") else {
            return nil
        }
        let createImage = unsafeBitCast(symbol, to: CreateImage.self)
        let includingWindow: UInt32 = 1 << 3      // kCGWindowListOptionIncludingWindow
        let bestResolution: UInt32 = 1 << 3       // kCGWindowImageBestResolution
        guard let image = createImage(CGRect.null, includingWindow, UInt32(window.windowNumber), bestResolution)?
            .takeRetainedValue(), image.width > 16, image.height > 16 else {
            return nil
        }
        return image
    }
}
