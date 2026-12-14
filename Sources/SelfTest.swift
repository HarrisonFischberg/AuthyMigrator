import Foundation
import CommonCrypto
import Security

/// Headless verification used by `AuthyMigrator --selftest`.
enum SelfTest {

    static func run() -> Bool {
        var failures = 0

        // 1) CA generation + persistence round-trip.
        do {
            let ca = try CertificateAuthority.loadOrCreate()
            check(ca.certificateDER.count > 200, "CA cert DER non-trivial", &failures)

            let again = try CertificateAuthority.loadOrCreate()
            check(again.certificateDER == ca.certificateDER, "CA persists across loads", &failures)

            // PEM sanity.
            let pem = String(data: ca.certificatePEM, encoding: .utf8) ?? ""
            check(pem.contains("BEGIN CERTIFICATE"), "PEM header present", &failures)
        } catch {
            failures += 1
            print("FAIL: CA loadOrCreate threw \(error)")
        }

        // 2) Leaf issuance + chain validation against the CA anchor.
        do {
            let ca = try CertificateAuthority.loadOrCreate()
            let (leafDER, _) = try ca.issueLeaf(dnsNames: ["api.authy.com", "www.authy.com"])
            guard let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData),
                  let caCert = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) else {
                let leafOK = SecCertificateCreateWithData(nil, leafDER as CFData) != nil
                let caOK = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) != nil
                print("FAIL: could not parse certs (leaf=\(leafOK) ca=\(caOK))")
                try? Data(CertificateAuthority.pemEncode(leafDER, label: "CERTIFICATE")).write(to: URL(fileURLWithPath: "/tmp/leafdebug.der"))
                throw NSError(domain: "selftest", code: -1)
            }

            var certs: [SecCertificate] = [leafCert]
            var trust: SecTrust?
            let status = SecTrustCreateWithCertificates(certs as CFArray,
                                                        SecPolicyCreateSSL(true, "api.authy.com" as CFString),
                                                        &trust)
            check(status == errSecSuccess, "SecTrustCreateWithCertificates ok (\(status))", &failures)

            if let trust {
                // Anchor only at our CA; do not consult system roots.
                SecTrustSetAnchorCertificates(trust, [caCert] as CFArray)
                SecTrustSetAnchorCertificatesOnly(trust, true)

                var secError: CFError?
                let result = SecTrustEvaluateWithError(trust, &secError)
                check(result, "Leaf validates against CA (\(String(describing: secError)))", &failures)
            } else {
                failures += 1
            }

            // openssl-readable check via PEM dump.
            let pem = String(data: CertificateAuthority.pemEncode(leafDER, label: "CERTIFICATE"), encoding: .utf8) ?? ""
            check(pem.contains("BEGIN CERTIFICATE") && pem.hasSuffix("\n"), "Leaf PEM well-formed", &failures)
        } catch {
            failures += 1
            print("FAIL: leaf issuance threw \(error)")
        }

        // 3) Decrypt round-trip: encrypt a known seed the way Authy does, then decrypt.
        do {
            let expectedSeed = "JBSWY3DPEHPK3PXP"
            let password = "correct horse battery staple"
            let salt = "0123456789abcdefsalt"
            let iterations = 10_000

            var key = [UInt8](repeating: 0, count: 32)
            let passwordBytes = Array(password.utf8)
            let saltBytes = Array(salt.utf8)
            let kdfStatus = key.withUnsafeMutableBufferPointer { outKey -> Int32 in
                saltBytes.withUnsafeBufferPointer { saltBuf in
                    passwordBytes.withUnsafeBufferPointer { pwBuf in
                        CCKeyDerivationPBKDF(
                            CCPBKDFAlgorithm(kCCPBKDF2),
                            pwBuf.baseAddress,
                            passwordBytes.count,
                            saltBuf.baseAddress,
                            saltBytes.count,
                            CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                            UInt32(clamping: iterations),
                            outKey.baseAddress,
                            outKey.count)
                    }
                }
            }
            check(kdfStatus == kCCSuccess, "Test KDF ok", &failures)

            let plaintext = Data(expectedSeed.utf8)
            var output = [UInt8](repeating: 0, count: plaintext.count + 16)
            var moved = 0
            let zeroIV = [UInt8](repeating: 0, count: 16)
            let cryptStatus = plaintext.withUnsafeBytes { raw in
                CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                        &key, 32, zeroIV,
                        raw.baseAddress, raw.count,
                        &output, output.count, &moved)
            }
            check(cryptStatus == kCCSuccess, "Test encryption ok", &failures)

            let token = AuthyToken(
                seed: nil,
                accountType: "someone@example.com",
                name: "Example",
                issuer: "Example Co",
                digits: 6,
                uniqueID: "selftest-1",
                encryptedSeedB64: Data(output.prefix(moved)).base64EncodedString(),
                salt: salt,
                kdfIterations: iterations,
                uniqueIVHex: nil
            )

            let seed = try Decryptor.decrypt(token, backupPassword: password)
            check(seed == expectedSeed, "Decrypt round-trip (\(seed))", &failures)

            // Wrong password must fail.
            do {
                _ = try Decryptor.decrypt(token, backupPassword: "wrong")
                failures += 1
                print("FAIL: wrong password unexpectedly succeeded")
            } catch {
                check(true, "Wrong password rejected (\(type(of: error)))", &failures)
            }

            // CSV export sanity.
            var withSeed = token
            withSeed.seed = seed
            let csv = String(data: Exporter.csv(from: [withSeed]), encoding: .utf8) ?? ""
            check(csv.contains("OTPAuth") && csv.contains("otpauth://totp/") && csv.contains(seed),
                  "CSV export contains otpauth URI", &failures)
        } catch {
            failures += 1
            print("FAIL: decrypt selftest threw \(error)")
        }

        if failures == 0 {
            print("SELFTEST PASSED ✅")
            return true
        } else {
            print("SELFTEST FAILED — \(failures) failure(s)")
            return false
        }
    }

    private static func check(_ condition: Bool, _ label: String, _ failures: inout Int) {
        if condition {
            print("ok  - \(label)")
        } else {
            failures += 1
            print("FAIL- \(label)")
        }
    }
}