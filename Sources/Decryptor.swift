import Foundation
import CommonCrypto

enum DecryptError: LocalizedError {
    case badBase64(String)
    case keyDerivationFailed(Int32)
    case decryptionFailed
    case notAValidSeed(String)

    var errorDescription: String? {
        switch self {
        case .badBase64(let id): return "Token \(id): encrypted seed is not valid base64."
        case .keyDerivationFailed(let code): return "Key derivation failed (code \(code))."
        case .decryptionFailed: return "Decryption failed — most likely a wrong backup password, or data corrupted in transit."
        case .notAValidSeed(let s): return "Decrypted to something that isn't a base32 seed: \"\(String(s.prefix(40)))\" — wrong password?"
        }
    }
}

/// Decrypts Authy's `encrypted_seed` values.
/// Scheme (verified against AlexTech01/Authy-iOS-MiTM decrypt.py):
///   key = PBKDF2-HMAC-SHA1(backupPassword, salt, iterations, 32 bytes)
///   plaintext = AES-256-CBC(key, iv, base64Decode(encrypted_seed)), PKCS7 padding
///   iv = unique_iv hex-decoded, or 16 zero bytes when absent.
enum Decryptor {

    static func decrypt(_ token: AuthyToken, backupPassword: String) throws -> String {
        guard let cipherData = Data(base64Encoded: token.encryptedSeedB64) else {
            throw DecryptError.badBase64(token.uniqueID)
        }

        // --- PBKDF2-HMAC-SHA1, 32-byte key ---
        var derivedKey = [UInt8](repeating: 0, count: 32)
        let saltBytes = Array(token.salt.utf8)
        let passwordBytes = Array(backupPassword.utf8)
        let rounds = UInt32(clamping: max(token.kdfIterations, 0))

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

        var output = [UInt8](repeating: 0, count: cipherData.count + 16)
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

        let plaintext = Data(output.prefix(movedBytes))
        guard let seedString = String(data: plaintext, encoding: .utf8), !seedString.isEmpty else {
            throw DecryptError.decryptionFailed
        }

        // Sanity check: an authenticator seed is base32.
        let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
        guard seedString.uppercased().rangeOfCharacter(from: allowed.inverted) == nil else {
            throw DecryptError.notAValidSeed(seedString)
        }
        return seedString.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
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