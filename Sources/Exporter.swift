import Foundation
import AppKit
import CoreImage

/// A file format the decrypted tokens can be written in.
///
/// Only `applePasswords` has been confirmed with a real import (105 tokens, macOS Passwords).
/// The others are written to each app's published import format and are labelled untested
/// in the app and the README until someone confirms them.
enum ExportFormat: String, CaseIterable, Identifiable {
    case applePasswords
    case uriList
    case qrPage
    case bitwardenCSV
    case bitwardenAuthenticator
    case protonAuthenticator
    case twoFAS
    case aegis

    var id: String { rawValue }

    /// True only for formats confirmed by importing real data.
    var isTested: Bool { self == .applePasswords }

    var menuTitle: String {
        switch self {
        case .applePasswords: return "Apple Passwords (CSV) — tested"
        case .uriList: return "otpauth:// list (text) — Ente Auth, Aegis and others"
        case .qrPage: return "QR codes (web page) — Google, Microsoft, any app that scans"
        case .bitwardenCSV: return "Bitwarden Password Manager (CSV)"
        case .bitwardenAuthenticator: return "Bitwarden Authenticator (JSON)"
        case .protonAuthenticator: return "Proton Authenticator (JSON)"
        case .twoFAS: return "2FAS backup (.2fas)"
        case .aegis: return "Aegis vault (JSON)"
        }
    }

    var buttonTitle: String {
        switch self {
        case .applePasswords, .bitwardenCSV: return "Export CSV…"
        case .uriList: return "Export Text File…"
        case .qrPage: return "Export QR Code Page…"
        case .bitwardenAuthenticator, .protonAuthenticator, .aegis: return "Export JSON…"
        case .twoFAS: return "Export 2FAS Backup…"
        }
    }

    var fileName: String {
        switch self {
        case .applePasswords: return "Authy-Codes.csv"
        case .uriList: return "Authy-Codes-otpauth.txt"
        case .qrPage: return "Authy-Codes-QR.html"
        case .bitwardenCSV: return "Authy-Codes-Bitwarden.csv"
        case .bitwardenAuthenticator: return "Authy-Codes-Bitwarden-Authenticator.json"
        case .protonAuthenticator: return "Authy-Codes-Proton.json"
        case .twoFAS: return "Authy-Codes.2fas"
        case .aegis: return "Authy-Codes-Aegis.json"
        }
    }

    /// Where the file goes, in one or two sentences.
    var importHint: String {
        switch self {
        case .applePasswords:
            return "On this Mac open Passwords and choose File → Import Passwords from File…"
        case .uriList:
            return "One otpauth:// address per line, the standard way authenticator apps describe a code. Ente Auth (Import codes → Plain text) and Aegis (Import from file → Plain text) read this, as do many others."
        case .qrPage:
            return "Opens in a browser with one QR code per account. Scan each with the new app's \"add account\" camera. Works with apps that have no file import, such as Google Authenticator and Microsoft Authenticator."
        case .bitwardenCSV:
            return "In the Bitwarden web app choose Tools → Import data → Bitwarden (csv). Each code becomes a login item with its verification code set."
        case .bitwardenAuthenticator:
            return "In Bitwarden Authenticator choose Settings → Import → Authenticator Export (JSON)."
        case .protonAuthenticator:
            return "In Proton Authenticator choose Settings → Import → Proton Authenticator."
        case .twoFAS:
            return "In 2FAS choose Settings → 2FAS Backup → Import and pick this file."
        case .aegis:
            return "In Aegis choose Settings → Import & Export → Import from file → Aegis."
        }
    }
}

/// Builds the export files. The Apple Passwords CSV is
/// Title,URL,Username,Password,Notes,OTPAuth; the other formats are described on `ExportFormat`.
enum Exporter {

    /// One token, reduced to what every export format needs.
    struct Entry {
        let title: String
        let issuer: String
        let account: String
        let secret: String      // base32, no padding
        let digits: Int
        let uri: String         // otpauth://totp/...
        let website: String     // "" unless the issuer is itself a domain name
        let notes: String       // "" or a remark such as a duplicate warning
    }

    /// Turns decrypted tokens into entries, in order. Tokens without a seed are skipped.
    /// The same secret under two Authy entries produces identical codes; both are kept
    /// (dropping one could lose the label the user relies on) and the later one says so.
    static func entries(from tokens: [AuthyToken]) -> (entries: [Entry], summary: Summary) {
        var result: [Entry] = []
        var firstTitleBySecret: [String: String] = [:]
        var duplicates = 0
        for token in tokens {
            guard let rawSeed = token.seed else { continue }
            // otpauth secrets are written without base32 padding.
            let seed = rawSeed.replacingOccurrences(of: "=", with: "")
            guard !seed.isEmpty else { continue }

            let who = token.identity
            let title = token.exportTitle
            var notes: [String] = []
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
            result.append(Entry(
                title: title,
                issuer: who.issuer,
                account: who.account,
                secret: seed,
                digits: token.digits,
                uri: otpauthURI(issuer: who.issuer, account: who.account, secret: seed, digits: token.digits),
                website: website(forIssuer: who.issuer),
                notes: notes.joined(separator: " ")
            ))
        }
        return (result, Summary(rowCount: result.count, duplicateCount: duplicates))
    }

    /// The file contents for one format.
    static func data(for format: ExportFormat, tokens: [AuthyToken]) -> (data: Data, summary: Summary) {
        let built = entries(from: tokens)
        let list = built.entries
        let data: Data
        switch format {
        case .applePasswords: data = applePasswordsCSV(list)
        case .uriList: data = Data((list.map { $0.uri }.joined(separator: "\n") + "\n").utf8)
        case .qrPage: data = qrPage(list)
        case .bitwardenCSV: data = bitwardenCSV(list)
        case .bitwardenAuthenticator: data = bitwardenAuthenticatorJSON(list)
        case .protonAuthenticator: data = protonJSON(list)
        case .twoFAS: data = twoFASJSON(list)
        case .aegis: data = aegisJSON(list)
        }
        return (data, built.summary)
    }

    // MARK: Apple Passwords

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
        data(for: .applePasswords, tokens: tokens)
    }

    /// Every decrypted token gets a row, whether or not a website is known for it.
    private static func applePasswordsCSV(_ list: [Entry]) -> Data {
        var lines = [header]
        for entry in list {
            lines.append([entry.title, entry.website, entry.account, "", entry.notes, entry.uri]
                .map(csvField).joined(separator: ","))
        }
        return Data((lines.joined(separator: "\r\n") + "\r\n").utf8)
    }

    // MARK: Other formats (written to each app's published import format; not yet confirmed by import)

    /// Bitwarden's own CSV layout for an individual vault. The code goes in `login_totp`.
    static let bitwardenHeader =
        "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp"

    private static func bitwardenCSV(_ list: [Entry]) -> Data {
        var lines = [bitwardenHeader]
        for entry in list {
            lines.append(["", "", "login", entry.title, entry.notes, "", "", entry.website, entry.account, "", entry.uri]
                .map(csvField).joined(separator: ","))
        }
        return Data((lines.joined(separator: "\r\n") + "\r\n").utf8)
    }

    private static func bitwardenAuthenticatorJSON(_ list: [Entry]) -> Data {
        let items: [[String: Any]] = list.map { entry in
            [
                "favorite": false,
                "id": UUID().uuidString.lowercased(),
                "login": ["totp": entry.uri, "username": entry.account] as [String: Any],
                "name": entry.title,
                "type": 1,
            ]
        }
        return json(["encrypted": false, "items": items])
    }

    private static func protonJSON(_ list: [Entry]) -> Data {
        let items: [[String: Any]] = list.map { entry in
            [
                "id": UUID().uuidString.lowercased(),
                "content": ["uri": entry.uri, "entry_type": "Totp", "name": entry.title] as [String: Any],
                "note": entry.notes.isEmpty ? NSNull() as Any : entry.notes as Any,
            ]
        }
        return json(["version": 1, "entries": items])
    }

    private static func twoFASJSON(_ list: [Entry]) -> Data {
        let now = Int(Date().timeIntervalSince1970 * 1000)
        var services: [[String: Any]] = []
        for (position, entry) in list.enumerated() {
            var otp: [String: Any] = [
                "digits": entry.digits,
                "period": 30,
                "algorithm": "SHA1",
                "tokenType": "TOTP",
                "source": "manual",
            ]
            if !entry.issuer.isEmpty { otp["issuer"] = entry.issuer }
            if !entry.account.isEmpty {
                otp["account"] = entry.account
                otp["label"] = entry.account
            }
            services.append([
                "name": entry.title,
                "secret": entry.secret,
                "updatedAt": now,
                "otp": otp,
                "order": ["position": position],
            ])
        }
        return json([
            "services": services,
            "groups": [Any](),
            "updatedAt": now,
            "schemaVersion": 4,
            "appOrigin": "ios",
        ])
    }

    private static func aegisJSON(_ list: [Entry]) -> Data {
        let items: [[String: Any]] = list.map { entry in
            [
                "type": "totp",
                "uuid": UUID().uuidString.lowercased(),
                "name": entry.account.isEmpty ? entry.title : entry.account,
                "issuer": entry.issuer,
                "note": entry.notes,
                "favorite": false,
                "icon": NSNull(),
                "icon_mime": NSNull(),
                "icon_hash": NSNull(),
                "info": ["secret": entry.secret, "algo": "SHA1", "digits": entry.digits, "period": 30] as [String: Any],
                "groups": [Any](),
            ]
        }
        return json([
            "version": 1,
            "header": ["slots": NSNull(), "params": NSNull()],
            "db": ["version": 3, "entries": items, "groups": [Any]()] as [String: Any],
        ])
    }

    private static func json(_ object: [String: Any]) -> Data {
        let options: JSONSerialization.WritingOptions = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return (try? JSONSerialization.data(withJSONObject: object, options: options)) ?? Data("{}".utf8)
    }

    /// A self-contained web page with one QR code per entry. Nothing is loaded from the network.
    private static func qrPage(_ list: [Entry]) -> Data {
        var cards = ""
        for entry in list {
            let image = qrPNG(for: entry.uri)?.base64EncodedString() ?? ""
            let subtitle = entry.account.isEmpty ? "" : "<p>\(htmlEscape(entry.account))</p>"
            let picture = image.isEmpty
                ? "<p>(QR code could not be drawn)</p>"
                : "<img alt=\"QR code\" src=\"data:image/png;base64,\(image)\">"
            cards += "<div class=\"card\"><h2>\(htmlEscape(entry.title))</h2>\(subtitle)\(picture)</div>\n"
        }
        let html = """
        <!doctype html><html><head><meta charset="utf-8"><title>Authy codes</title>
        <style>
        body{font-family:-apple-system,sans-serif;margin:24px}
        .warn{background:#fff3cd;border:1px solid #e0c36a;padding:12px;border-radius:8px;max-width:760px}
        .grid{display:flex;flex-wrap:wrap;gap:16px;margin-top:20px}
        .card{border:1px solid #ccc;border-radius:8px;padding:12px;width:230px;text-align:center;break-inside:avoid}
        .card h2{font-size:15px;margin:0 0 2px}.card p{font-size:12px;color:#555;margin:0 0 8px;word-break:break-all}
        .card img{width:200px;height:200px;image-rendering:pixelated}
        </style></head><body>
        <h1>\(list.count) two-factor codes</h1>
        <p class="warn">Each QR code is the secret for one account. Anyone who can see this page can
        generate your codes. Scan each code into your new app, then delete this file. Do not print,
        email or upload it.</p>
        <div class="grid">
        \(cards)</div></body></html>
        """
        return Data(html.utf8)
    }

    private static func qrPNG(for text: String) -> Data? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 8, y: 8)) else {
            return nil
        }
        return NSBitmapImageRep(ciImage: output).representation(using: .png, properties: [:])
    }

    private static func htmlEscape(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\"", with: "&quot;")
    }

    // MARK: Shared helpers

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

    /// Presents a save panel and writes the file readable by the current user only.
    /// Returns the saved URL and what was written, or nil on cancel or failure.
    @MainActor
    static func savePanel(tokens: [AuthyToken], format: ExportFormat = .applePasswords) -> (url: URL, summary: Summary)? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = format.fileName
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
                return savePanel(tokens: tokens, format: format)
            }
        }

        let built = data(for: format, tokens: tokens)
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
