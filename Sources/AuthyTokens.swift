import Foundation

/// One Authy token as it appears inside the encrypted cloud backup.
struct AuthyToken: Codable {
    var seed: String? = nil     // decrypted base32 TOTP secret (filled after unlock)
    let accountType: String?   // email or username shown in Authy
    let name: String?          // token nickname
    let issuer: String?        // service name (Google, GitHub, ...)
    let digits: Int
    let uniqueID: String
    let encryptedSeedB64: String
    let salt: String
    let kdfIterations: Int
    let uniqueIVHex: String?   // nil => all-zero IV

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
            uniqueIVHex: iv
        )
    }

    /// Human-readable label for logs/UI.
    var displayName: String {
        let service = issuer ?? name ?? "unknown"
        if let acct = accountType, !acct.isEmpty { return "\(service) — \(acct)" }
        return service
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