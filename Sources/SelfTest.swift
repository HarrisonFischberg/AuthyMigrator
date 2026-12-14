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
            let (leafDER, _) = try ca.issueLeaf(dnsNames: ["api.authy.com"])
            guard let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData),
                  let caCert = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) else {
                let leafOK = SecCertificateCreateWithData(nil, leafDER as CFData) != nil
                let caOK = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) != nil
                print("FAIL: could not parse certs (leaf=\(leafOK) ca=\(caOK))")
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

            // Name constraint: the CA is limited to the intercepted hosts, so a certificate it
            // signs for any other site must not validate. Whether the constraint is honoured
            // is up to the operating system, so a miss is reported loudly but is not a failure
            // of this build.
            let (otherDER, _) = try ca.issueLeaf(dnsNames: ["example.com"])
            if validates(leafDER: otherDER, caDER: ca.certificateDER, host: "example.com") {
                print("WARN- this macOS accepted a certificate for example.com from the constrained CA.")
                print("      The name constraint is not being enforced here: rely on the CA's short lifetime")
                print("      and remove the AuthyMigrator profile from the iPhone as soon as you are done.")
            } else {
                print("ok  - CA name constraint enforced (a certificate for example.com is rejected)")
            }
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

            // CSV shape: header, quoting, line endings, and duplicate-secret detection.
            let tricky = AuthyToken(
                seed: seed,
                accountType: nil,
                name: "Smith, \"Bob\"",
                issuer: "Acme, Inc.",
                digits: 6,
                uniqueID: "selftest-3",
                encryptedSeedB64: "",
                salt: "",
                kdfIterations: 1,
                uniqueIVHex: nil
            )
            let built = Exporter.build(from: [withSeed, tricky])
            let builtText = String(data: built.data, encoding: .utf8) ?? ""
            check(builtText.hasPrefix(Exporter.header + "\r\n") && builtText.hasSuffix("\r\n"),
                  "CSV starts with the Passwords header and ends with a line break", &failures)
            check(builtText.contains("\"Smith, \"\"Bob\"\"\""), "CSV quotes commas and doubles quotes", &failures)
            check(built.summary.rowCount == 2 && built.summary.duplicateCount == 1,
                  "Duplicate secret is detected (\(built.summary.duplicateCount))", &failures)

            // Every export format: produced from the same two tokens, each must carry both
            // entries and the secret, and the JSON ones must parse with the expected layout.
            let exportTokens = [withSeed, tricky]
            for format in ExportFormat.allCases {
                let out = Exporter.data(for: format, tokens: exportTokens)
                let text = String(data: out.data, encoding: .utf8) ?? ""
                let carriesSecret = format == .qrPage ? text.contains("data:image/png;base64,") : text.contains(seed)
                check(out.summary.rowCount == 2 && !text.isEmpty && carriesSecret,
                      "Export \(format.rawValue) holds both entries", &failures)
            }
            func parsed(_ format: ExportFormat) -> [String: Any] {
                let data = Exporter.data(for: format, tokens: exportTokens).data
                return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
            }
            let uriLines = (String(data: Exporter.data(for: .uriList, tokens: exportTokens).data, encoding: .utf8) ?? "")
                .split(separator: "\n")
            let allURIs = uriLines.allSatisfy { $0.hasPrefix("otpauth://totp/") }
            check(uriLines.count == 2 && allURIs, "URI list has one otpauth address per line", &failures)

            let bitwardenText = String(data: Exporter.data(for: .bitwardenCSV, tokens: exportTokens).data, encoding: .utf8) ?? ""
            let bitwardenRows = bitwardenText.components(separatedBy: "\r\n").filter { !$0.isEmpty }
            check(bitwardenRows.first == Exporter.bitwardenHeader && bitwardenRows.count == 3
                  && bitwardenRows[1].hasPrefix(",,login,"),
                  "Bitwarden CSV has its header and login rows", &failures)

            let bwItems = parsed(.bitwardenAuthenticator)["items"] as? [[String: Any]] ?? []
            let bwLogin = bwItems.first?["login"] as? [String: Any] ?? [:]
            let bwTotp = bwLogin["totp"] as? String ?? ""
            check(bwItems.count == 2 && bwTotp.hasPrefix("otpauth://totp/"),
                  "Bitwarden Authenticator JSON has items with a totp address", &failures)

            let protonEntries = parsed(.protonAuthenticator)["entries"] as? [[String: Any]] ?? []
            let protonContent = protonEntries.first?["content"] as? [String: Any] ?? [:]
            let protonType = protonContent["entry_type"] as? String ?? ""
            let protonURI = protonContent["uri"] as? String ?? ""
            check(protonEntries.count == 2 && protonType == "Totp" && protonURI.hasPrefix("otpauth://totp/"),
                  "Proton JSON has Totp entries with a uri", &failures)

            let twoFAS = parsed(.twoFAS)
            let services = twoFAS["services"] as? [[String: Any]] ?? []
            let firstOTP = services.first?["otp"] as? [String: Any] ?? [:]
            let serviceSecret = services.first?["secret"] as? String ?? ""
            let schema = twoFAS["schemaVersion"] as? Int ?? 0
            let tokenType = firstOTP["tokenType"] as? String ?? ""
            check(services.count == 2 && serviceSecret == seed && schema == 4 && tokenType == "TOTP",
                  "2FAS backup has services with secrets (schema \(schema))", &failures)

            let aegisDB = parsed(.aegis)["db"] as? [String: Any] ?? [:]
            let aegisEntries = aegisDB["entries"] as? [[String: Any]] ?? []
            let aegisInfo = aegisEntries.first?["info"] as? [String: Any] ?? [:]
            let aegisSecret = aegisInfo["secret"] as? String ?? ""
            let aegisDigits = aegisInfo["digits"] as? Int ?? 0
            check(aegisEntries.count == 2 && aegisSecret == seed && aegisDigits == 6,
                  "Aegis vault has totp entries with info", &failures)

            check(ExportFormat.allCases.filter { $0.isTested } == [.applePasswords],
                  "Only the Apple Passwords export is marked tested", &failures)

            // URL column: only an issuer that is itself a domain name becomes a website.
            let domainURL: String = Exporter.website(forIssuer: "Example.com")
            let nameURL: String = Exporter.website(forIssuer: "Example Co")
            let addressURL: String = Exporter.website(forIssuer: "user@example.com")
            check(domainURL == "https://example.com/", "A domain issuer fills the URL column (\(domainURL))", &failures)
            check(nameURL.isEmpty && addressURL.isEmpty, "Other issuers leave the URL column empty", &failures)

            // unique_iv path: newer Authy records carry a per-token IV in hex. The plaintext is
            // grouped and lower-case on purpose, to exercise the secret clean-up as well.
            let ivBytes: [UInt8] = (0..<16).map { UInt8($0 * 7 + 3) }
            let ivHex = ivBytes.map { String(format: "%02x", $0) }.joined()
            if let cipherB64 = authyEncrypt("jbsw y3dp-ehpk 3pxp", password: password, salt: salt,
                                            iterations: iterations, iv: ivBytes) {
                var ivToken = AuthyToken(
                    seed: nil,
                    accountType: "authenticator",
                    name: "Example:someone@example.com",
                    issuer: nil,
                    digits: 6,
                    uniqueID: "selftest-2",
                    encryptedSeedB64: cipherB64,
                    salt: salt,
                    kdfIterations: iterations,
                    uniqueIVHex: ivHex
                )
                let ivSeed = try Decryptor.decrypt(ivToken, backupPassword: password)
                check(ivSeed == expectedSeed, "unique_iv record decrypts and the secret is normalised", &failures)

                ivToken.seed = ivSeed
                let who = ivToken.identity
                check(who.issuer == "Example" && who.account == "someone@example.com",
                      "Issuer and account are split from the label (\(who.issuer) / \(who.account))", &failures)
                let uri = Exporter.otpauthURI(issuer: who.issuer, account: who.account, secret: ivSeed, digits: 6)
                let expectedURI = "otpauth://totp/Example:someone%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30"
                check(uri == expectedURI, "otpauth URI follows the Key URI format", &failures)
            } else {
                failures += 1
                print("FAIL- could not build the unique_iv fixture")
            }
        } catch {
            failures += 1
            print("FAIL: decrypt selftest threw \(error)")
        }

        // 4) Secret clean-up and capture parsing.
        let rejectsPunctuation: Bool = Decryptor.normalizeSeed("not base32!") == nil
        let rejectsBadDigits: Bool = Decryptor.normalizeSeed("ABCD0189") == nil
        let rejectsBlank: Bool = Decryptor.normalizeSeed("   ") == nil
        check(rejectsPunctuation && rejectsBadDigits && rejectsBlank, "Plaintext that is not base32 is rejected", &failures)

        let sample = #"{"message":"success","authenticator_tokens":[{"account_type":"example","digits":6,"encrypted_seed":"AAAA","issuer":"Example.com","key_derivation_iterations":100000,"logo":"example","name":"Example.com","original_name":"Example.com","password_timestamp":12345678,"salt":"abc]\"def","unique_id":"123456","unique_iv":null}],"deleted":[],"success":true}"#
        let scanned = TokenScanner.extractTokens(from: Data(sample.utf8))
        check(scanned.count == 1, "Token array is found inside a captured response (\(scanned.count))", &failures)
        if let first = scanned.first {
            let idOK: Bool = first.uniqueID == "123456"
            let roundsOK: Bool = first.kdfIterations == 100000
            let ivOK: Bool = first.uniqueIVHex == nil
            check(idOK && roundsOK && ivOK, "Captured token fields are read correctly", &failures)
            check(first.displayName == "Example.com", "Token is named from Authy's fields (\(first.displayName))", &failures)
        }

        // 5) Who the proxy serves and where it will tunnel to.
        func ip(_ a: UInt32, _ b: UInt32, _ c: UInt32, _ d: UInt32) -> UInt32 {
            var value: UInt32 = a
            value = (value << 8) | b
            value = (value << 8) | c
            value = (value << 8) | d
            return value
        }
        let lanClients = [ip(192, 168, 1, 20), ip(10, 0, 0, 5), ip(172, 20, 10, 2), ip(169, 254, 7, 7)]
        let internalTargets = [ip(127, 0, 0, 1), ip(169, 254, 169, 254), ip(192, 168, 1, 1), ip(10, 1, 2, 3),
                               ip(172, 31, 255, 255), ip(100, 64, 0, 1), ip(0, 0, 0, 0), ip(224, 0, 0, 251)]
        let publicTargets = [ip(1, 1, 1, 1), ip(8, 8, 8, 8), ip(172, 32, 0, 1), ip(100, 128, 0, 1)]
        let lanAccepted: Bool = lanClients.allSatisfy({ MitmProxy.isPrivateLAN($0) })
        let publicNotLAN: Bool = !MitmProxy.isPrivateLAN(ip(8, 8, 8, 8))
        check(lanAccepted && publicNotLAN, "Only local-network devices can pair with the proxy", &failures)
        let internalRefused: Bool = internalTargets.allSatisfy({ !MitmProxy.isPublicIPv4($0) })
        check(internalRefused, "Tunnels to local and private addresses are refused", &failures)
        let publicAllowed: Bool = publicTargets.allSatisfy({ MitmProxy.isPublicIPv4($0) })
        check(publicAllowed, "Tunnels to public addresses are allowed", &failures)
        let parsed: UInt32? = MitmProxy.parseIPv4("172.20.10.2")
        let parsedOK: Bool = parsed == ip(172, 20, 10, 2)
        let formattedOK: Bool = MitmProxy.dotted(ip(172, 20, 10, 1)) == "172.20.10.1"
        let rejectsShort: Bool = MitmProxy.parseIPv4("1.2.3") == nil
        let rejectsLarge: Bool = MitmProxy.parseIPv4("256.1.1.1") == nil
        let rejectsLong: Bool = MitmProxy.parseIPv4("1.2.3.4.5") == nil
        check(parsedOK && formattedOK && rejectsShort && rejectsLarge && rejectsLong,
              "Cable-link addresses are parsed strictly", &failures)

        if failures == 0 {
            print("SELFTEST PASSED ✅")
            return true
        } else {
            print("SELFTEST FAILED — \(failures) failure(s)")
            return false
        }
    }

    /// True when `leafDER` chains to `caDER`, and to nothing else, for `host`.
    private static func validates(leafDER: Data, caDER: Data, host: String) -> Bool {
        guard let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData),
              let caCert = SecCertificateCreateWithData(nil, caDER as CFData) else { return false }
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates([leafCert] as CFArray,
                                                    SecPolicyCreateSSL(true, host as CFString),
                                                    &trust)
        guard status == errSecSuccess, let trust else { return false }
        SecTrustSetAnchorCertificates(trust, [caCert] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var secError: CFError?
        return SecTrustEvaluateWithError(trust, &secError)
    }

    /// Encrypts `seed` the way Authy does: PBKDF2-HMAC-SHA1 key, AES-256-CBC, PKCS7 padding.
    private static func authyEncrypt(_ seed: String, password: String, salt: String,
                                     iterations: Int, iv: [UInt8]) -> String? {
        guard iv.count == 16 else { return nil }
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
        guard kdfStatus == kCCSuccess else { return nil }

        let plaintext = Data(seed.utf8)
        var output = [UInt8](repeating: 0, count: plaintext.count + 16)
        var moved = 0
        let cryptStatus = plaintext.withUnsafeBytes { raw in
            CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding),
                    &key, 32, iv,
                    raw.baseAddress, raw.count,
                    &output, output.count, &moved)
        }
        guard cryptStatus == kCCSuccess else { return nil }
        return Data(output.prefix(moved)).base64EncodedString()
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