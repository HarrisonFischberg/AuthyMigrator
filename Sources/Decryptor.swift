import Foundation
import CommonCrypto

enum DecryptError: LocalizedError {
    case badBase64(String)
    case badParameters(String)
    case keyDerivationFailed(Int32)
    case decryptionFailed
    case notAValidSeed

    // None of these messages may ever include decrypted bytes: a "wrong format" seed is
    // still a seed, and error strings end up in logs and on screen.
    var errorDescription: String? {
        switch self {
        case .badBase64(let id): return "Token \(id): encrypted seed is not valid base64."
        case .badParameters(let id): return "Token \(id): the backup record has implausible encryption parameters."
        case .keyDerivationFailed(let code): return "Key derivation failed (code \(code))."
        case .decryptionFailed: return "Decryption failed — most likely a wrong backup password, or data corrupted in transit."
        case .notAValidSeed: return "Decrypted, but the result is not a base32 authenticator secret."
        }
    }

    /// Short reason shown next to a token that was left out of the export.
    var shortReason: String {
        switch self {
        case .badBase64, .badParameters: return "the captured record is malformed"
        case .keyDerivationFailed: return "key derivation failed"
        case .decryptionFailed: return "wrong backup password for this token"
        case .notAValidSeed: return "decrypted, but not a standard authenticator secret"
        }
    }
}

/// Decrypts Authy's `encrypted_seed` values.
/// Scheme (verified against AlexTech01/Authy-iOS-MiTM decrypt.py):
///   key = PBKDF2-HMAC-SHA1(backupPassword, salt, iterations, 32 bytes)
///   plaintext = AES-256-CBC(key, iv, base64Decode(encrypted_seed)), PKCS7 padding
///   iv = unique_iv hex-decoded, or 16 zero bytes when absent.
enum Decryptor {

    /// Authy has used 1,000 and 100,000 rounds. Anything far outside that range is not a real
    /// backup record, and an absurd count would only hang the app.
    static let maxIterations = 10_000_000

    static func decrypt(_ token: AuthyToken, backupPassword: String) throws -> String {
        guard let cipherData = Data(base64Encoded: token.encryptedSeedB64) else {
            throw DecryptError.badBase64(token.uniqueID)
        }
        guard !cipherData.isEmpty, cipherData.count % 16 == 0, cipherData.count <= 4096,
              token.kdfIterations >= 1, token.kdfIterations <= maxIterations else {
            throw DecryptError.badParameters(token.uniqueID)
        }

        // --- PBKDF2-HMAC-SHA1, 32-byte key ---
        var derivedKey = [UInt8](repeating: 0, count: 32)
        var passwordBytes = Array(backupPassword.utf8)
        var output = [UInt8](repeating: 0, count: cipherData.count + 16)
        // Zero our copies of the password, the key and the plaintext on every exit path.
        defer {
            wipe(&derivedKey)
            wipe(&passwordBytes)
            wipe(&output)
        }
        let saltBytes = Array(token.salt.utf8)
        let rounds = UInt32(clamping: token.kdfIterations)

        let derivationStatus = derivedKey.withUnsafeMutableBufferPointer { outKey -> Int32 in
            saltBytes.withUnsafeBufferPointer { saltBuf in
                passwordBytes.withUnsafeBufferPointer { pwBuf in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwBuf.baseAddress,
                        passwordBytes.count,
                        saltBuf.baseAddress,
                        saltBytes.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                        rounds,
                        outKey.baseAddress,
                        outKey.count
                    )
                }
            }
        }
        guard derivationStatus == kCCSuccess else {
            throw DecryptError.keyDerivationFailed(derivationStatus)
        }

        // --- AES-256-CBC with PKCS7 padding ---
        var iv = [UInt8](repeating: 0, count: 16)
        if let hex = token.uniqueIVHex, !hex.isEmpty {
            guard hex.count == 32 else { throw DecryptError.decryptionFailed }
            for byteIndex in 0..<16 {
                let hi = Decryptor.hexDigit(hex, at: byteIndex * 2)
                let lo = Decryptor.hexDigit(hex, at: byteIndex * 2 + 1)
                guard hi >= 0, lo >= 0 else { throw DecryptError.decryptionFailed }
                iv[byteIndex] = UInt8((hi << 4) | lo)
            }
        }

        var movedBytes = 0
        let cryptStatus = output.withUnsafeMutableBufferPointer { outBuf -> Int32 in
            derivedKey.withUnsafeBufferPointer { keyBuf in
                iv.withUnsafeBufferPointer { ivBuf in
                    cipherData.withUnsafeBytes { cipherRaw in
                        CCCrypt(
                            CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyBuf.baseAddress,
                            32,
                            ivBuf.baseAddress,
                            cipherRaw.baseAddress,
                            cipherData.count,
                            outBuf.baseAddress,
                            outBuf.count,
                            &movedBytes
                        )
                    }
                }
            }
        }
        guard cryptStatus == kCCSuccess else { throw DecryptError.decryptionFailed }

        guard movedBytes > 0, movedBytes <= output.count,
              let seedString = String(bytes: output.prefix(movedBytes), encoding: .utf8),
              !seedString.isEmpty else {
            throw DecryptError.decryptionFailed
        }
        guard let seed = normalizeSeed(seedString) else {
            throw DecryptError.notAValidSeed
        }
        return seed
    }

    /// Canonical form of an authenticator secret: upper-case base32, no spaces, hyphens or
    /// padding. Services print secrets in groups ("abcd efgh ..."), and Authy stores them as
    /// entered, so the raw value is cleaned up before it is judged. Returns nil when what is
    /// left is not base32.
    static func normalizeSeed(_ raw: String) -> String? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        while text.hasSuffix("=") { text.removeLast() }

        let base32 = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz234567")
        var cleaned = ""
        for scalar in text.unicodeScalars {
            if CharacterSet.whitespacesAndNewlines.contains(scalar) || scalar == "-" { continue }
            guard base32.contains(scalar) else { return nil }
            cleaned.unicodeScalars.append(scalar)
        }
        return cleaned.isEmpty ? nil : cleaned.uppercased()
    }

    private static func wipe(_ bytes: inout [UInt8]) {
        let count = bytes.count
        guard count > 0 else { return }
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                _ = memset_s(base, rsize_t(count), 0, rsize_t(count))
            }
        }
    }

    /// Hex digit value at `offset`, or -1 for non-hex.
    private static func hexDigit(_ hex: String, at offset: Int) -> Int {
        let bytes = Array(hex.utf8)
        guard offset < bytes.count else { return -1 }
        switch bytes[offset] {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return Int(bytes[offset] - UInt8(ascii: "0"))
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return Int(bytes[offset] - UInt8(ascii: "a")) + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return Int(bytes[offset] - UInt8(ascii: "A")) + 10
        default: return -1
        }
    }
}
