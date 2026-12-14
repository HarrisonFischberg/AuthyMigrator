import Foundation
import AppKit

/// Builds an Apple-Passwords-compatible CSV (Title,URL,Username,Password,Notes,OTPAuth).
enum Exporter {

    static func csv(from tokens: [AuthyToken]) -> Data {
        var lines = ["Title,URL,Username,Password,Notes,OTPAuth"]
        for token in tokens {
            guard let seed = token.seed else { continue }
            let title = token.issuer ?? token.displayName
            let username = username(for: token)
            let label = [token.issuer, token.accountType].compactMap { $0 }.joined(separator: ":")

            var otpQuery = "secret=\(seed)"
            otpQuery += "&algorithm=SHA1&digits=\(token.digits)&period=30"
            let otpAuth = "otpauth://totp/\(percentEncode(label))?\(otpQuery)"

            var notes: [String] = []
            if token.digits != 6 {
                notes.append("Apple Passwords may not support \(token.digits)-digit codes.")
            }

            let url = Exporter.urlFor(username: username, issuer: token.issuer)
            lines.append([title, url, username, "", notes.joined(separator: " "), otpAuth]
                .map(csvField).joined(separator: ","))
        }
        return Data(lines.joined(separator: "\r\n").utf8)
    }

    /// Authy stores the account either in `account_type` (usually an email/phone) or `name`.
    private static func username(for token: AuthyToken) -> String {
        let candidates = [token.accountType, token.name]
        for candidate in candidates.compactMap({ $0 }) where !candidate.isEmpty {
            if candidate.contains("@") || looksDomainish(candidate) || isPhoneLike(candidate) {
                return candidate
            }
        }
        // Fall back to the first non-issuer-looking value.
        for candidate in candidates.compactMap({ $0 }) {
            let lower = candidate.lowercased()
            if !(token.issuer?.lowercased() == lower) && !candidate.isEmpty { return candidate }
        }
        return ""
    }

    private static func looksDomainish(_ s: String) -> Bool {
        s.range(of: #"^[A-Za-z0-9._%+-]+\.[A-Za-z]{2,}$"#, options: .regularExpression) != nil
    }

    private static func isPhoneLike(_ s: String) -> Bool {
        let digits = s.filter { $0.isNumber }.count
        return digits >= 7 && s.count <= 20
    }

    /// Apple skips rows with a blank/invalid URL. Derive one from an email or issuer
    /// domain when possible; otherwise use a harmless placeholder.
    static func urlFor(username: String, issuer: String?) -> String {
        if let email = username.split(separator: "@").last, !email.isEmpty,
           looksDomainish(String(email)) {
            return "https://\(String(email).lowercased())"
        }
        if let issuer, looksDomainish(issuer) { return "https://\(issuer.lowercased())" }
        return "https://example.com"
    }

    /// RFC4180 quoting + percent-encoding for the otpauth label.
    private static func csvField(_ value: String) -> String {
        if value.contains(",") || value.contains("\"") || value.contains("\n") {
            return "\"\(value.replacingOccurrences(of: "\"", with: "\"\""))\""
        }
        return value
    }

    static func percentEncode(_ string: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        return string.addingPercentEncoding(withAllowedCharacters: allowed) ?? string
    }

    /// Presents a save panel and writes the CSV. Returns the saved URL, or nil on cancel.
    @MainActor
    static func savePanel(tokens: [AuthyToken]) -> URL? {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "Authy-Codes.csv"
        panel.canCreateDirectories = true

        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        do {
            try csv(from: tokens).write(to: url, options: .atomic)
            return url
        } catch {
            NSSound.beep()
            return nil
        }
    }
}