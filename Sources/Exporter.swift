import Foundation
import AppKit

/// Builds an Apple-Passwords-compatible CSV (Title,URL,Username,Password,Notes,OTPAuth).
enum Exporter {

    struct Summary {
        let rowCount: Int
        let duplicateCount: Int
    }

    /// The six case-sensitive column names the Passwords importer expects, in this order.
    static let header = "Title,URL,Username,Password,Notes,OTPAuth"

    static func csv(from tokens: [AuthyToken]) -> Data {
        build(from: tokens).data
    }

    static func build(from tokens: [AuthyToken]) -> (data: Data, summary: Summary) {
        var lines = [header]
        var firstTitleBySecret: [String: String] = [:]
        var duplicates = 0
        var rows = 0

        for token in tokens {
            guard let rawSeed = token.seed else { continue }
            // otpauth secrets are written without base32 padding.
            let seed = rawSeed.replacingOccurrences(of: "=", with: "")
            guard !seed.isEmpty else { continue }

            let who = token.identity
            let title = token.exportTitle

            var notes: [String] = []
            // The same secret under two Authy entries produces identical codes. Both rows are
            // kept (dropping one could lose the label the user relies on) and the later one says so.
            let secretKey = "\(seed)|\(token.digits)"
            if let firstTitle = firstTitleBySecret[secretKey] {
                duplicates += 1
                notes.append("Same secret as \(firstTitle): this entry is a duplicate in Authy.")
            } else {
                firstTitleBySecret[secretKey] = title
            }
            if token.digits != 6 {
                notes.append("\(token.digits)-digit code.")
            }

            let otpAuth = otpauthURI(issuer: who.issuer, account: who.account,
                                     secret: seed, digits: token.digits)
            // Every decrypted token gets a row, whether or not a website is known for it.
            let siteURL = Exporter.website(forIssuer: who.issuer)
            lines.append([title, siteURL, who.account, "", notes.joined(separator: " "), otpAuth]
                .map(csvField).joined(separator: ","))
            rows += 1
        }

        let text = lines.joined(separator: "\r\n") + "\r\n"
        return (Data(text.utf8), Summary(rowCount: rows, duplicateCount: duplicates))
    }

    /// Key URI format: otpauth://totp/Issuer:account?secret=...&issuer=Issuer&algorithm=...
    /// The issuer appears both as the label prefix and as a parameter, as the format recommends.
    /// Authy only ever generates SHA-1, 30-second codes for these tokens, so both are fixed.
    static func otpauthURI(issuer: String, account: String, secret: String, digits: Int) -> String {
        let label: String
        if !issuer.isEmpty && !account.isEmpty {
            label = "\(percentEncode(issuer)):\(percentEncode(account))"
        } else {
            label = percentEncode(issuer.isEmpty ? account : issuer)
        }
        var query = "secret=\(secret)"
        if !issuer.isEmpty {
            query += "&issuer=\(percentEncode(issuer))"
        }
        query += "&algorithm=SHA1&digits=\(digits)&period=30"
        return "otpauth://totp/\(label)?\(query)"
    }

    /// The URL column: filled only when the issuer is itself a bare domain name, such as
    /// "Example.com", so Passwords can file the entry under that site. Any other issuer gets
    /// no URL rather than a guess, and its row is exported all the same.
    static func website(forIssuer issuer: String) -> String {
        let candidate = issuer.trimmingCharacters(in: .whitespaces).lowercased()
        let pattern = #"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"#
        guard candidate.range(of: pattern, options: .regularExpression) != nil else { return "" }
        return "https://\(candidate)/"
    }

    /// RFC 4180 quoting: a field with a comma, quote, line break or outer whitespace is wrapped
    /// in quotes with inner quotes doubled.
    ///
    /// Fields are deliberately not prefixed to defuse spreadsheet formulas: that would corrupt
    /// real usernames such as "+15551234567" or "@handle" for the Passwords importer. Import
    /// the file into Passwords directly rather than opening it in a spreadsheet.
    static func csvField(_ value: String) -> String {
        let markers: [String] = [",", "\"", "\n", "\r"]
        var needsQuoting = false
        for marker in markers where value.contains(marker) {
            needsQuoting = true
        }
        if value != value.trimmingCharacters(in: .whitespaces) {
            needsQuoting = true
        }
        if needsQuoting {
            return "\"\(value.replacingOccurrences(of: "\"", with: "\"\""))\""
        }
        return value
    }

    /// Percent-encodes everything except RFC 3986 unreserved ASCII characters.
    static func percentEncode(_ string: String) -> String {
        let unreserved = CharacterSet(charactersIn:
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        return string.addingPercentEncoding(withAllowedCharacters: unreserved) ?? string
    }

    /// True when files saved in `directory` are uploaded to a cloud service.
    static func isCloudSynced(_ directory: URL) -> Bool {
        let path = directory.resolvingSymlinksInPath().path
        if path.contains("/Library/Mobile Documents") || path.contains("/Library/CloudStorage") {
            return true
        }
        if let values = try? directory.resourceValues(forKeys: [.isUbiquitousItemKey]),
           values.isUbiquitousItem == true {
            return true
        }
        return false
    }

    /// Presents a save panel and writes the CSV readable by the current user only.
    /// Returns the saved URL and what was written, or nil on cancel or failure.
    @MainActor
    static func savePanel(tokens: [AuthyToken]) -> (url: URL, summary: Summary)? {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.nameFieldStringValue = "Authy-Codes.csv"
        panel.canCreateDirectories = true
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first
        panel.message = "This file will hold your 2FA secrets in plain text. Keep it on this Mac and delete it as soon as the import is done."

        guard panel.runModal() == .OK, let url = panel.url else { return nil }

        if isCloudSynced(url.deletingLastPathComponent()) {
            let alert = NSAlert()
            alert.alertStyle = .warning
            alert.messageText = "This folder syncs to the cloud"
            alert.informativeText = "Saving here uploads your 2FA secrets, unencrypted, to a cloud drive, where copies can outlive the file. Choose a folder that stays on this Mac, such as Downloads."
            alert.addButton(withTitle: "Choose Another Folder")
            alert.addButton(withTitle: "Save Here Anyway")
            if alert.runModal() == .alertFirstButtonReturn {
                return savePanel(tokens: tokens)
            }
        }

        let built = build(from: tokens)
        guard SecureStore.writePrivate(built.data, to: url) else {
            NSSound.beep()
            return nil
        }
        // Keep the plaintext file out of Time Machine for the short time it exists.
        var savedURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? savedURL.setResourceValues(values)
        return (savedURL, built.summary)
    }
}
