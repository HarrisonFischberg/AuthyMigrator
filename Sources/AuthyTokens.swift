import Foundation

/// One Authy token as it appears inside the encrypted cloud backup.
struct AuthyToken: Codable {
    var seed: String? = nil     // decrypted base32 TOTP secret (filled after unlock, never persisted)
    let accountType: String?   // Authy's icon/brand slug ("google", "authenticator", ...), not an account name
    let name: String?          // the nickname shown in Authy (user-editable)
    let issuer: String?        // service name (Google, GitHub, ...), often missing on older tokens
    let digits: Int
    let uniqueID: String
    let encryptedSeedB64: String
    let salt: String
    let kdfIterations: Int
    let uniqueIVHex: String?   // nil => all-zero IV
    var originalName: String? = nil   // the otpauth label Authy first saw, usually "Issuer:account"

    static func parse(_ any: Any) -> AuthyToken? {
        guard let dict = any as? [String: Any],
              let seed = dict["encrypted_seed"] as? String,
              let salt = dict["salt"] as? String,
              let uid = (dict["unique_id"] as? String) ?? (dict["uuid"] as? String),
              let iterations = (dict["key_derivation_iterations"] as? NSNumber)?.intValue
        else { return nil }

        var iv: String?
        if let raw = dict["unique_iv"] as? String, !raw.isEmpty {
            iv = raw
        }

        return AuthyToken(
            accountType: dict["account_type"] as? String,
            name: (dict["name"] as? String) ?? (dict["original_name"] as? String),
            issuer: dict["issuer"] as? String,
            digits: (dict["digits"] as? NSNumber)?.intValue ?? 6,
            uniqueID: uid,
            encryptedSeedB64: seed,
            salt: salt,
            kdfIterations: iterations,
            uniqueIVHex: iv,
            originalName: dict["original_name"] as? String
        )
    }

    // MARK: Naming

    private static func clean(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    private static func sameText(_ a: String, _ b: String) -> Bool {
        a.caseInsensitiveCompare(b) == .orderedSame
    }

    /// The service and account this token belongs to, worked out from Authy's fields.
    ///
    /// Authy keeps the original otpauth label in `original_name` ("Issuer:account"), the
    /// nickname the user sees in `name`, and uses `account_type` only to pick an icon. The
    /// icon slug is therefore a last resort for the service and never used as the account.
    var identity: (issuer: String, account: String) {
        let nickname = Self.clean(name)
        let label = Self.clean(originalName) ?? nickname

        var labelIssuer: String?
        var labelAccount: String?
        if let label = label, let colon = label.firstIndex(of: ":") {
            labelIssuer = Self.clean(String(label[label.startIndex..<colon]))
            labelAccount = Self.clean(String(label[label.index(after: colon)...]))
        }

        var iconName: String?
        if let slug = Self.clean(accountType), !Self.sameText(slug, "authenticator") {
            iconName = slug.capitalized
        }

        var named = Self.clean(issuer) ?? labelIssuer
        if named == nil, let nickname = nickname, nickname.contains("@"), let iconName = iconName {
            // No issuer anywhere and the nickname is an address: the icon is the best service name.
            named = iconName
        }
        let service: String
        if let named = named {
            service = named
        } else if let nickname = nickname {
            service = nickname
        } else if let label = label {
            service = label
        } else if let iconName = iconName {
            service = iconName
        } else {
            service = "Authy token \(uniqueID)"
        }

        var account = ""
        if let labelAccount = labelAccount {
            account = labelAccount
        } else if let label = label, !label.contains(":"), !Self.sameText(label, service) {
            account = label
        } else if let nickname = nickname, !nickname.contains(":"), !Self.sameText(nickname, service) {
            account = nickname
        }
        return (service, account)
    }

    /// Title for the exported entry: the nickname the user knows from Authy when it is a plain
    /// name, otherwise the service.
    var exportTitle: String {
        let who = identity
        if let nickname = Self.clean(name), !nickname.contains(":"), !Self.sameText(nickname, who.account) {
            return nickname
        }
        return who.issuer
    }

    /// Human-readable label for logs/UI. Never contains secret material.
    var displayName: String {
        let who = identity
        let title = exportTitle
        if who.account.isEmpty { return title }
        return "\(title) — \(who.account)"
    }
}

/// Finds the `authenticator_tokens` JSON array inside an arbitrary HTTP response body.
enum TokenScanner {

    static func extractTokens(from data: Data) -> [AuthyToken] {
        guard let keyRange = data.range(of: Data("authenticator_tokens".utf8)) else { return [] }
        var idx = keyRange.upperBound
        while idx < data.count, data[idx] != UInt8(ascii: "[") { idx += 1 }
        guard idx < data.count else { return [] }
        guard let arrayData = balancedArray(in: data, from: idx),
              let arr = try? JSONSerialization.jsonObject(with: arrayData) as? [Any] else { return [] }
        return arr.compactMap(AuthyToken.parse)
    }

    /// Describes the structure of a JSON response for troubleshooting: key names, value kinds
    /// and array sizes only. No value from the response is ever included.
    static func describeShape(of data: Data) -> String {
        guard let object = try? JSONSerialization.jsonObject(with: data) else {
            return "\(data.count) bytes, not JSON"
        }
        guard let dict = object as? [String: Any] else {
            return "\(data.count) bytes, JSON but not an object"
        }
        var parts: [String] = []
        for key in dict.keys.sorted() {
            if let array = dict[key] as? [Any] {
                var entryKeys = Set<String>()
                for entry in array {
                    if let entryDict = entry as? [String: Any] {
                        for entryKey in entryDict.keys { entryKeys.insert(entryKey) }
                    }
                }
                let keyList = entryKeys.sorted().joined(separator: " ")
                parts.append("\(key)[\(array.count)]{\(keyList)}")
            } else {
                parts.append(key)
            }
        }
        return "\(data.count) bytes; " + parts.joined(separator: ", ")
    }

    /// Returns the bytes of the `[ ... ]` array starting at `start`, honoring strings/escapes.
    private static func balancedArray(in data: Data, from start: Int) -> Data? {
        var depth = 0
        var inString = false
        var escaped = false
        var i = start
        while i < data.count {
            let byte = data[i]
            if inString {
                if escaped { escaped = false }
                else if byte == UInt8(ascii: "\\") { escaped = true }
                else if byte == UInt8(ascii: "\"") { inString = false }
            } else {
                switch byte {
                case UInt8(ascii: "\""): inString = true
                case UInt8(ascii: "["): depth += 1
                case UInt8(ascii: "]"):
                    depth -= 1
                    if depth == 0 { return data.subdata(in: start..<(i + 1)) }
                default: break
                }
            }
            i += 1
        }
        return nil
    }
}
