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

    /// The cable link between this Mac and an iPhone that has Personal Hotspot switched on.
    /// That hotspot link is the only IP network iOS offers over a USB cable.
    struct USBLink: Equatable {
        let interface: String      // BSD name of the "iPhone USB" port, e.g. "en7"
        let macAddress: String     // this Mac's address on the cable
        let phoneAddress: String   // the iPhone's address on the cable (it is the link's router)
    }

    /// Finds the "iPhone USB" network port and returns the two addresses on it, or nil when no
    /// iPhone is plugged in or Personal Hotspot is off. Only the cable port qualifies: a Mac
    /// that joined the same hotspot over Wi-Fi is deliberately not accepted.
    static func iPhoneUSBLink() -> USBLink? {
        guard let ports = run("/usr/sbin/networksetup", args: ["-listallhardwareports"]) else { return nil }
        var onPhonePort = false
        for rawLine in ports.components(separatedBy: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("Hardware Port:") {
                onPhonePort = line.contains("iPhone") || line.contains("iPad")
            } else if onPhonePort && line.hasPrefix("Device:") {
                onPhonePort = false
                let device = String(line.dropFirst("Device:".count)).trimmingCharacters(in: .whitespaces)
                guard !device.isEmpty,
                      let mac = trimmedOutput("/usr/sbin/ipconfig", ["getifaddr", device]),
                      let phone = trimmedOutput("/usr/sbin/ipconfig", ["getoption", device, "router"]) else {
                    continue
                }
                return USBLink(interface: device, macAddress: mac, phoneAddress: phone)
            }
        }
        return nil
    }

    private static func trimmedOutput(_ launchPath: String, _ args: [String]) -> String? {
        guard let text = run(launchPath, args: args)?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else { return nil }
        return text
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