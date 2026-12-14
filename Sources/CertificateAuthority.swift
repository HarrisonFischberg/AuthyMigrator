import Foundation
import Security
import CommonCrypto

// MARK: - Minimal DER encoder (only what X.509 needs)

enum DER {
    static func length(_ n: Int) -> Data {
        if n < 0x80 { return Data([UInt8(n)]) }
        var bytes: [UInt8] = []
        var value = n
        while value > 0 { bytes.insert(UInt8(value & 0xFF), at: 0); value >>= 8 }
        return Data([UInt8(0x80 | bytes.count)] + bytes)
    }

    static func tlv(_ tag: UInt8, _ content: Data) -> Data {
        Data([tag]) + length(content.count) + content
    }

    static func seq(_ parts: [Data]) -> Data { tlv(0x30, parts.reduce(Data(), +)) }

    /// INTEGER from unsigned big-endian bytes (adds leading 0x00 when high bit set).
    static func integer(_ value: Data) -> Data {
        var b = value
        while b.count > 1, b.first == 0 { b.removeFirst() }
        if (b.first ?? 0) & 0x80 != 0 { b.insert(0, at: 0) }
        return tlv(0x02, b)
    }

    static func integer(_ value: Int) -> Data {
        integer(Data(withUnsafeBytes(of: value.bigEndian) { Data($0) }))
    }

    /// BOOLEAN TRUE (0xFF).
    static var booleanTrue: Data { tlv(0x01, Data([0xFF])) }

    static func oid(_ components: [Int]) -> Data {
        precondition(!components.isEmpty)
        var bytes: [UInt8] = [UInt8(40 * components[0] + components[1])]
        for component in components.dropFirst(2) {
            var value = component
            if value < 128 {
                bytes.append(UInt8(value))
            } else {
                var encoded: [UInt8] = []
                while value > 0 { encoded.insert(UInt8(value & 0x7F), at: 0); value >>= 7 }
                for (index, byte) in encoded.enumerated() {
                    bytes.append(byte | (index == encoded.count - 1 ? 0 : 0x80))
                }
            }
        }
        return tlv(0x06, Data(bytes))
    }

    static func bitString(_ payload: Data) -> Data { tlv(0x03, Data([0x00]) + payload) }
    static func octetString(_ payload: Data) -> Data { tlv(0x04, payload) }
    static func utf8String(_ string: String) -> Data { tlv(0x0C, Data(string.utf8)) }
    static func ia5String(_ string: String) -> Data { tlv(0x16, Data(string.utf8)) }

    /// UTCTime, e.g. "261213120000Z". Valid until 2050 which is plenty here.
    static func utcTime(_ date: Date) -> Data {
        // Pin the calendar and locale: with the user's defaults, a Buddhist or Japanese
        // calendar or non-Latin digits would produce a certificate no client can parse.
        let formatter = DateFormatter()
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(0x17, Data(formatter.string(from: date).utf8))
    }

    /// Converts an SEC ECDSA signature to DER SEQUENCE{r,s}.
    /// Handles both pre-encoded DER (starts 0x30) and IEEE P1363 r||s fixed-width input.
    static func ecdsaSignatureToDER(_ sig: Data) -> Data {
        if sig.first == 0x30, let inner = derSequenceBody(sig), !inner.isEmpty {
            return sig
        }
        let half = sig.count / 2
        precondition(!sig.isEmpty && sig.count % 2 == 0, "expected fixed-width r||s")
        return seq([integer(Data(sig.prefix(half))), integer(Data(sig.suffix(half)))])
    }

    /// Returns true when `data` looks like a well-formed DER SEQUENCE of the same length.
    static func derSequenceBody(_ data: Data) -> Data? {
        guard data.count >= 2, data[0] == 0x30 else { return nil }
        let first = data[data.startIndex + 1]
        let contentOffset: Int
        let contentLength: Int
        if first < 0x80 {
            contentOffset = 2
            contentLength = Int(first)
        } else if first == 0x81, data.count >= 3 {
            contentOffset = 3
            contentLength = Int(data[data.startIndex + 2])
        } else {
            return nil // long form not expected for signatures; treat as non-DER
        }
        guard contentLength > 0, contentOffset + contentLength == data.count else { return nil }
        return data.subdata(in: data.startIndex + contentOffset..<data.endIndex)
    }
}

// MARK: - Certificate Authority

struct CertificateAuthority {
    let certificateDER: Data
    let privateKey: SecKey

    // Common OIDs used below.
    private static let oidCommonName = [2, 5, 4, 3]
    private static let oidECDSAWithSHA256 = [1, 2, 840, 10045, 4, 3, 2]
    private static let oidBasicConstraints = [2, 5, 29, 19]
    private static let oidSubjectAltName = [2, 5, 29, 17]
    private static let oidNameConstraints = [2, 5, 29, 30]
    private static let oidExtKeyUsage = [2, 5, 29, 37]
    private static let oidExtKeyUsageServerAuth = [1, 3, 6, 1, 5, 5, 7, 3, 1]

    /// The only hosts this tool decrypts. The proxy intercepts exactly these names and the CA
    /// is name-constrained to them, so the CA cannot vouch for any other site.
    static let interceptHosts = ["api.authy.com"]

    /// The CA only has to outlive one migration. A short life limits what a leftover
    /// trusted profile on the iPhone is worth to anyone who later obtains the key.
    static let caLifetime: TimeInterval = 86400
    static let leafLifetime: TimeInterval = 86400

    var certificatePEM: Data { Self.pemEncode(certificateDER, label: "CERTIFICATE") }

    /// SHA-256 of the CA certificate, to compare by eye with what the iPhone shows before
    /// trusting it. The certificate is fetched over plain HTTP, so this is the only check
    /// that the profile installed is the one this Mac generated.
    var sha256Fingerprint: String {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        certificateDER.withUnsafeBytes { raw in
            _ = CC_SHA256(raw.baseAddress, CC_LONG(raw.count), &digest)
        }
        return digest.map { String(format: "%02X", $0) }.joined(separator: " ")
    }

    // MARK: Persistence

    private static var certFileURL: URL { SecureStore.directory.appendingPathComponent("authymigrator-ca.der") }
    private static var keyFileURL: URL { SecureStore.directory.appendingPathComponent("authymigrator-ca-key.sec1") }
    private static var metaFileURL: URL { SecureStore.directory.appendingPathComponent("authymigrator-ca-meta.json") }

    /// Bumped whenever the CA's shape changes, so CAs written by older builds are replaced.
    private static let metaVersion = 2

    private struct Meta: Codable {
        let version: Int
        let notAfter: Double   // seconds since 1970
    }

    /// Loads the persisted CA, creating (and persisting) one when there is none, when it was
    /// written by an older build (unconstrained, five-year CA), or when it is about to expire.
    static func loadOrCreate() throws -> CertificateAuthority {
        if let existing = loadPersisted() { return existing }

        let notAfter = Date().addingTimeInterval(caLifetime)
        let ca = try generate(notAfter: notAfter)
        persist(ca, notAfter: notAfter)
        return ca
    }

    private static func loadPersisted() -> CertificateAuthority? {
        guard let metaData = try? Data(contentsOf: metaFileURL),
              let meta = try? JSONDecoder().decode(Meta.self, from: metaData),
              meta.version == metaVersion,
              Date().timeIntervalSince1970 < meta.notAfter - 3600,
              let certData = try? Data(contentsOf: certFileURL),
              let keyData = try? Data(contentsOf: keyFileURL) else { return nil }

        var importError: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(keyData as CFData, [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
        ] as CFDictionary, &importError) else {
            importError?.release()
            return nil
        }
        return CertificateAuthority(certificateDER: certData, privateKey: key)
    }

    private static func persist(_ ca: CertificateAuthority, notAfter: Date) {
        deleteFromDisk()
        SecureStore.writePrivate(ca.certificateDER, to: certFileURL)
        if let keyData = exportPrivateKeySEC1(ca.privateKey) {
            SecureStore.writePrivate(keyData, to: keyFileURL)
        }
        let meta = Meta(version: metaVersion, notAfter: notAfter.timeIntervalSince1970)
        if let metaData = try? JSONEncoder().encode(meta) {
            SecureStore.writePrivate(metaData, to: metaFileURL)
        }
    }

    /// Removes the CA key and certificate from this Mac. Call when the migration is finished:
    /// once the key is gone, a profile left behind on the iPhone can no longer be abused.
    static func deleteFromDisk() {
        for url in [keyFileURL, certFileURL, metaFileURL] {
            SecureStore.wipeAndDelete(url)
        }
    }

    // MARK: Generation

    private static func generate(notAfter: Date) throws -> CertificateAuthority {
        var error: Unmanaged<CFError>?
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        guard let caKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw error?.takeRetainedValue() ?? NSError(domain: "AuthyMigrator", code: 1)
        }

        // Self-signed root CA, name-constrained to the hosts this tool intercepts.
        let spki = try subjectPublicKeyInfo(for: caKey)
        let der = buildCertificateDER(
            subjectCommonName: "AuthyMigrator Root CA",
            issuerCommonName: "AuthyMigrator Root CA",
            subjectSPKI: spki,
            notBefore: Date().addingTimeInterval(-86400),
            notAfter: notAfter,
            signingKey: caKey,
            isCA: true,
            dnsNames: [],
            permittedDNSNames: interceptHosts
        )
        return CertificateAuthority(certificateDER: der, privateKey: caKey)
    }

    /// Issues a short-lived leaf certificate for `dnsNames`, signed by this CA.
    /// The common name defaults to the first DNS name so it also satisfies the CA's name constraint.
    func issueLeaf(dnsNames: [String], commonName: String? = nil) throws -> (cert: Data, key: SecKey) {
        var error: Unmanaged<CFError>?
        guard let leafKey = SecKeyCreateRandomKey([
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ] as CFDictionary, &error) else {
            throw error?.takeRetainedValue() ?? NSError(domain: "AuthyMigrator", code: 2)
        }
        let leafSPKI = try Self.subjectPublicKeyInfo(for: leafKey)
        let now = Date()
        let fallbackName: String = dnsNames.first ?? "AuthyMigrator Proxy"
        let leafName: String = commonName ?? fallbackName
        let der = CertificateAuthority.buildCertificateDER(
            subjectCommonName: leafName,
            issuerCommonName: "AuthyMigrator Root CA",
            subjectSPKI: leafSPKI,
            notBefore: now.addingTimeInterval(-86400),
            notAfter: now.addingTimeInterval(Self.leafLifetime),
            signingKey: privateKey,
            isCA: false,
            dnsNames: dnsNames
        )
        return (der, leafKey)
    }

    /// SubjectPublicKeyInfo DER for a P-256 key pair.
    private static func subjectPublicKeyInfo(for key: SecKey) throws -> Data {
        // Always go through the public half. The external form of a P-256 *private* key is
        // 04 || X || Y || K, so anything derived from it by slicing bytes risks copying the
        // secret scalar K into a certificate that is then served to the network.
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw NSError(domain: "AuthyMigrator", code: 3)
        }
        var error: Unmanaged<CFError>?
        guard let point = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw error?.takeRetainedValue() ?? NSError(domain: "AuthyMigrator", code: 3)
        }
        // A P-256 public key is the uncompressed point 04 || X (32 bytes) || Y (32 bytes).
        guard point.count == 65, point.first == 0x04 else {
            throw NSError(domain: "AuthyMigrator", code: 4)
        }
        let algorithmIdentifier = DER.seq([
            DER.oid([1, 2, 840, 10045, 2, 1]),   // id-ecPublicKey
            DER.oid([1, 2, 840, 10045, 3, 1, 7]) // prime256v1
        ])
        return DER.seq([algorithmIdentifier, DER.bitString(point)])
    }

    private static func exportPrivateKeySEC1(_ key: SecKey) -> Data? {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else { return nil }
        return data
    }


    // MARK: X.509 construction

    private static func buildCertificateDER(
        subjectCommonName: String,
        issuerCommonName: String,
        subjectSPKI: Data,
        notBefore: Date,
        notAfter: Date,
        signingKey: SecKey,
        isCA: Bool,
        dnsNames: [String],
        permittedDNSNames: [String] = []
    ) -> Data {
        let signatureAlgorithm = DER.seq([DER.oid(oidECDSAWithSHA256)])

        func name(_ cn: String) -> Data {
            // Name ::= SEQUENCE OF RDN; each RDN is a SET of AttributeTypeAndValue.
            let rdn = DER.seq([DER.oid(oidCommonName), DER.utf8String(cn)])
            return DER.seq([DER.tlv(0x31, rdn)])
        }

        var extensions: [Data] = []
        // basicConstraints
        let basicConstraintsValue = isCA ? DER.seq([DER.booleanTrue]) : DER.seq([])
        var bcExtensionParts: [Data] = [DER.oid(oidBasicConstraints)]
        if isCA { bcExtensionParts.append(DER.booleanTrue) }
        bcExtensionParts.append(DER.octetString(basicConstraintsValue))
        extensions.append(DER.seq(bcExtensionParts))

        if isCA && !permittedDNSNames.isEmpty {
            // nameConstraints (critical, OID 2.5.29.30): this CA may only vouch for the listed
            // DNS names and their subdomains. A client that honours the extension rejects any
            // certificate this CA signs for another site, so a stolen CA key is of little use.
            //   NameConstraints ::= SEQUENCE { permittedSubtrees [0] GeneralSubtrees }
            //   GeneralSubtree  ::= SEQUENCE { base GeneralName }   -- dNSName is [2] IA5String
            let subtrees = permittedDNSNames.map { DER.seq([DER.tlv(0x82, Data($0.utf8))]) }
            let permittedSubtrees = DER.tlv(0xA0, subtrees.reduce(Data(), +))
            extensions.append(DER.seq([
                DER.oid(oidNameConstraints),
                DER.booleanTrue,
                DER.octetString(DER.seq([permittedSubtrees])),
            ]))
        }

        if !isCA {
            // extKeyUsage = serverAuth (extension OID 2.5.29.37)
            let ekuValue = DER.seq([DER.oid(oidExtKeyUsageServerAuth)])
            extensions.append(DER.seq([
                DER.oid(oidExtKeyUsage),
                DER.booleanTrue,
                DER.octetString(ekuValue),
            ]))

            // subjectAltName = dNSNames
            if !dnsNames.isEmpty {
                extensions.append(DER.seq([
                    DER.oid(oidSubjectAltName),
                    DER.octetString(DER.seq(dnsNames.map { DER.tlv(0x82, Data($0.utf8)) })),
                ]))
            }
        }

        var serialBytes: [UInt8] = []
        for _ in 0..<8 { serialBytes.append(UInt8.random(in: 0...255)) }
        if serialBytes.first == 0 { serialBytes[0] = 1 } // avoid leading zero / negative

        let tbs = DER.seq([
            DER.tlv(0xA0, DER.integer(2)),                        // [0] version v3
            DER.integer(Data(serialBytes)),                       // serial
            signatureAlgorithm,                                   // algorithm inside TBS
            name(issuerCommonName),                               // issuer
            DER.seq([DER.utcTime(notBefore), DER.utcTime(notAfter)]), // validity
            name(subjectCommonName),                              // subject
            subjectSPKI,                                          // SPKI
            extensions.isEmpty ? Data() : DER.tlv(0xA3, DER.seq(extensions)), // [3] extensions
        ])

        var error: Unmanaged<CFError>?
        guard let p1363Signature = SecKeyCreateSignature(signingKey, .ecdsaSignatureMessageX962SHA256, tbs as CFData, &error) as Data? else {
            fatalError("ECDSA signing failed: \(String(describing: error))")
        }
        let derSignature = DER.ecdsaSignatureToDER(p1363Signature)

        return DER.seq([tbs, signatureAlgorithm, DER.bitString(derSignature)])
    }

    static func pemEncode(_ der: Data, label: String) -> Data {
        let base64 = der.base64EncodedString(options: .lineLength64Characters)
        var out = Data("-----BEGIN \(label)-----\n".utf8)
        out.append(Data(base64.utf8))
        out.append(Data("\n-----END \(label)-----\n".utf8))
        return out
    }

    /// .mobileconfig that installs this CA as a root on iOS.
    func mobileconfig() -> Data {
        let base64 = certificateDER.base64EncodedString(options: [.lineLength64Characters])
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
            <key>PayloadContent</key>
            <array>
                <dict>
                    <key>PayloadType</key>
                    <string>com.apple.security.root</string>
                    <key>PayloadVersion</key>
                    <integer>1</integer>
                    <key>PayloadIdentifier</key>
                    <string>dev.authymigrator.ca.certificate</string>
                    <key>PayloadUUID</key>
                    <string>8A9D3B0E-77C2-4C61-9F4A-AUTHYMIGRATR01</string>
                    <key>PayloadDisplayName</key>
                    <string>AuthyMigrator Root CA</string>
                    <key>PayloadContent</key>
                    <data>
        \(base64)
                    </data>
                </dict>
            </array>
            <key>PayloadType</key>
            <string>Configuration</string>
            <key>PayloadVersion</key>
            <integer>1</integer>
            <key>PayloadIdentifier</key>
            <string>dev.authymigrator.ca.profile</string>
            <key>PayloadUUID</key>
            <string>8A9D3B0E-77C2-4C61-9F4A-AUTHYMIGRATR02</string>
            <key>PayloadDisplayName</key>
            <string>AuthyMigrator Root CA</string>
        </dict>
        </plist>
        """
        return Data(xml.utf8)
    }
}