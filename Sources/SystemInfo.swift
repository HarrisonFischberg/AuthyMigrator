import Foundation

/// Network helpers for pointing an iPhone at this Mac's built-in proxy.
enum SystemInfo {

    /// Best-effort LAN IPv4 of this Mac (the address the iPhone will proxy through).
    static func localIPAddress() -> String? {
        // Find the default route interface, then ask for its IPv4 address.
        if let routeOutput = run("/sbin/route", args: ["-n", "get", "default"]),
           let iface = routeOutput.components(separatedBy: "\n")
               .first(where: { $0.contains("interface:") })?
               .components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces) {
            if let ip = run("/usr/sbin/ipconfig", args: ["getifaddr", iface])?
                .trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
                return ip
            }
        }
        // Fallback: try common interface names.
        for iface in ["en0", "en1", "en2", "bridge0"] {
            if let ip = run("/usr/sbin/ipconfig", args: ["getifaddr", iface])?
                .trimmingCharacters(in: .whitespacesAndNewlines), !ip.isEmpty {
                return ip
            }
        }
        return nil
    }

    private static func run(_ launchPath: String, args: [String]) -> String? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: launchPath)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        do {
            try proc.run()
        } catch {
            return nil
        }
        let data = outPipe.fileHandleForReading.readDataToEndOfFile()
        _ = errPipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return String(data: data, encoding: .utf8)
    }
}