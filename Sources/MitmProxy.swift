import Foundation
import Security
import Darwin

/// Minimal built-in MITM proxy. The iPhone points its Wi-Fi HTTP proxy at this Mac.
///
/// What it will and will not do:
///  - Only requests to `CertificateAuthority.interceptHosts` (api.authy.com) are TLS-terminated,
///    forwarded unchanged to the real host, and their responses scanned for encrypted tokens.
///  - Every other HTTPS connection is piped through untouched, and only to public addresses on
///    port 443, so the proxy cannot be used to reach this Mac's own services or its networks.
///  - By default it listens on the local network and serves only the first local-network
///    device to connect (trust on first use). In cable mode (`--cable`) it listens only on
///    the "iPhone USB" link and serves only the iPhone at the other end.
///  - The proxy never originates a request of its own, and never forwards a request it could
///    not read completely, so it cannot write anything to Authy that the app did not send.
final class MitmProxy {
    private let port: UInt16
    private let ca: CertificateAuthority
    private var listenFD: Int32 = -1
    private let stateLock = NSLock()
    private var running = false
    private var activeFDs = Set<Int32>()
    private var pairedClient: UInt32?            // IPv4, host byte order
    private var reportedOnce = Set<String>()
    private let localAddresses: Set<UInt32>
    /// Address the listener binds to, in host byte order. Zero means every interface.
    private let bindAddress: UInt32
    /// When set, the single remote address that is served (the iPhone on the cable).
    private let onlyClient: UInt32?

    /// Upstream requests use a throwaway session: no disk cache, no cookie jar, no stored
    /// credentials, and redirects are handed back to the phone instead of being followed here.
    private let upstream: URLSession
    private let upstreamDelegate: NoRedirectDelegate

    var onLog: ((String) -> Void)?
    var onTokens: (([AuthyToken]) -> Void)?

    private static let maxHeadBytes = 64 * 1024
    private static let maxBodyBytes = 8 * 1024 * 1024
    private static let headTerminator = Data("\r\n\r\n".utf8)

    /// Request headers that describe one hop and must not be copied to the next.
    private static let hopByHopRequestHeaders: Set<String> = [
        "host", "content-length", "connection", "proxy-connection", "keep-alive",
        "accept-encoding", "transfer-encoding", "te", "trailer", "upgrade",
        "proxy-authorization", "expect",
    ]

    /// Response headers that no longer describe the body we relay: URLSession has already
    /// decompressed and de-chunked it, so the original framing headers would be lies.
    private static let staleResponseHeaders: Set<String> = [
        "content-length", "content-encoding", "transfer-encoding", "connection",
        "keep-alive", "proxy-connection", "alt-svc",
    ]

    /// - Parameters:
    ///   - bindAddress: the one local address to listen on (host byte order), or 0 for all.
    ///     Cable mode passes the Mac's address on the "iPhone USB" link, so nothing on Wi-Fi
    ///     or Ethernet can even open a connection to the proxy.
    ///   - onlyClient: the one remote address to serve, or nil to pair with the first
    ///     local-network device. Cable mode passes the iPhone's address on that link.
    init(port: UInt16, ca: CertificateAuthority, bindAddress: UInt32 = 0, onlyClient: UInt32? = nil) {
        self.port = port
        self.ca = ca
        self.bindAddress = bindAddress
        self.onlyClient = onlyClient
        self.localAddresses = MitmProxy.localIPv4Addresses()

        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 30
        config.timeoutIntervalForResource = 60
        let delegate = NoRedirectDelegate()
        self.upstreamDelegate = delegate
        self.upstream = URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    deinit {
        upstream.finishTasksAndInvalidate()
    }

    // MARK: Lifecycle

    func start() throws {
        // A peer that hangs up mid-write must produce an error, not kill the app.
        signal(SIGPIPE, SIG_IGN)

        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw posixError(errno) }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = bindAddress.bigEndian // 0 = INADDR_ANY; cable mode binds the USB link only
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0 else { let code = errno; close(fd); throw posixError(code) }
        guard listen(fd, 16) == 0 else { let code = errno; close(fd); throw posixError(code) }

        stateLock.lock()
        running = true
        listenFD = fd
        pairedClient = nil
        reportedOnce.removeAll()
        stateLock.unlock()
        Thread.detachNewThread { [weak self] in self?.acceptLoop(fd) }
    }

    /// Stops listening and ends every connection that is still open.
    func stop() {
        stateLock.lock()
        running = false
        let fd = listenFD
        listenFD = -1
        // Done under the lock so a handler cannot close its descriptor (and let the number be
        // reused) between our reading the set and shutting the socket down.
        for active in activeFDs { shutdown(active, SHUT_RDWR) }
        stateLock.unlock()
        if fd >= 0 { close(fd) }
    }

    private func isRunning() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return running
    }

    private func track(_ fd: Int32) {
        stateLock.lock()
        activeFDs.insert(fd)
        stateLock.unlock()
    }

    private func untrackAndClose(_ fd: Int32) {
        stateLock.lock()
        activeFDs.remove(fd)
        stateLock.unlock()
        close(fd)
    }

    /// Logs a message the first time it is seen, so a noisy peer cannot flood the log.
    private func logOnce(_ message: String) {
        stateLock.lock()
        let isNew = reportedOnce.count < 64 && reportedOnce.insert(message).inserted
        stateLock.unlock()
        if isNew { onLog?(message) }
    }

    private func acceptLoop(_ listener: Int32) {
        while isRunning() {
            var client = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &client) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listener, $0, &len)
                }
            }
            if cfd < 0 {
                if errno != EINTR { usleep(50_000) }
                continue
            }
            guard admit(UInt32(bigEndian: client.sin_addr.s_addr)) else {
                close(cfd)
                continue
            }
            configureSocket(cfd, timeoutSeconds: 60)
            track(cfd)
            // One thread per connection: a tunnel blocks for as long as it is open, and the
            // shared dispatch pool would run out of threads with a phone's worth of them.
            Thread.detachNewThread { [weak self] in
                guard let self else { close(cfd); return }
                self.handle(cfd)
            }
        }
    }

    private func posixError(_ code: Int32) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(code))])
    }

    private func configureSocket(_ fd: Int32, timeoutSeconds: Int) {
        var on: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
    }

    // MARK: Who may connect

    /// The proxy has to listen on the LAN, so it decides for itself whom to serve: this Mac,
    /// plus the first private-network device that connects. Anyone else is refused, which keeps
    /// other machines on the Wi-Fi from borrowing the proxy while capture is running.
    private func admit(_ ip: UInt32) -> Bool {
        if MitmProxy.isLoopback(ip) || localAddresses.contains(ip) { return true }
        if let onlyClient = onlyClient {
            // Cable mode: the iPhone at the other end of the cable, and nobody else. Other
            // devices that joined the phone's hotspot share this subnet and are turned away.
            if ip == onlyClient { return true }
            logOnce("Refused \(MitmProxy.dotted(ip)): only the iPhone on the cable (\(MitmProxy.dotted(onlyClient))) is served.")
            return false
        }
        guard MitmProxy.isPrivateLAN(ip) else {
            logOnce("Refused \(MitmProxy.dotted(ip)): not a local-network address.")
            return false
        }
        stateLock.lock()
        let firstDevice = pairedClient == nil
        if firstDevice { pairedClient = ip }
        let allowed = pairedClient == ip
        stateLock.unlock()

        if firstDevice {
            onLog?("Paired with \(MitmProxy.dotted(ip)). Other devices are ignored until capture restarts.")
        } else if !allowed {
            logOnce("Refused \(MitmProxy.dotted(ip)): capture is paired with another device. If that is your iPhone, stop and start capture again.")
        }
        return allowed
    }

    static func isLoopback(_ ip: UInt32) -> Bool {
        let top8: UInt32 = ip >> 24
        return top8 == 127
    }

    /// RFC 1918 private ranges plus link-local, i.e. where an iPhone on the same network lives.
    static func isPrivateLAN(_ ip: UInt32) -> Bool {
        let top8: UInt32 = ip >> 24
        let top12: UInt32 = ip >> 20
        let top16: UInt32 = ip >> 16
        if top8 == 10 { return true }          // 10.0.0.0/8
        if top12 == 0xAC1 { return true }      // 172.16.0.0/12
        if top16 == 0xC0A8 { return true }     // 192.168.0.0/16
        if top16 == 0xA9FE { return true }     // 169.254.0.0/16
        return false
    }

    /// True only for addresses on the public internet.
    static func isPublicIPv4(_ ip: UInt32) -> Bool {
        let top8: UInt32 = ip >> 24
        let top10: UInt32 = ip >> 22
        if top8 == 0 { return false }          // "this network"
        if top8 == 127 { return false }        // loopback
        if top8 >= 224 { return false }        // multicast and reserved
        if isPrivateLAN(ip) { return false }
        if top10 == 0x191 { return false }     // 100.64.0.0/10 carrier-grade NAT
        return true
    }

    /// True only for global unicast IPv6 (2000::/3), or NAT64 addresses that wrap a public IPv4.
    static func isPublicIPv6(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return false }
        let nat64Prefix: [UInt8] = [0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0]
        if Array(bytes[0..<12]) == nat64Prefix {
            var embedded = UInt32(bytes[12])
            embedded = (embedded << 8) | UInt32(bytes[13])
            embedded = (embedded << 8) | UInt32(bytes[14])
            embedded = (embedded << 8) | UInt32(bytes[15])
            return isPublicIPv4(embedded)
        }
        let topBits: UInt8 = bytes[0] & 0xE0
        return topBits == 0x20
    }

    static func isPublic(_ address: UnsafePointer<sockaddr>) -> Bool {
        switch Int32(address.pointee.sa_family) {
        case AF_INET:
            let raw = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                $0.pointee.sin_addr.s_addr
            }
            return isPublicIPv4(UInt32(bigEndian: raw))
        case AF_INET6:
            let bytes = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { pointer -> [UInt8] in
                var v6 = pointer.pointee.sin6_addr
                return withUnsafeBytes(of: &v6) { Array($0) }
            }
            return isPublicIPv6(bytes)
        default:
            return false
        }
    }

    static func dotted(_ ip: UInt32) -> String {
        let a: UInt32 = ip >> 24
        let b: UInt32 = (ip >> 16) & 0xFF
        let c: UInt32 = (ip >> 8) & 0xFF
        let d: UInt32 = ip & 0xFF
        return "\(a).\(b).\(c).\(d)"
    }

    /// Parses dotted-quad IPv4 text into host byte order, or nil when it is not exactly that.
    static func parseIPv4(_ text: String) -> UInt32? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard let byte = UInt8(part) else { return nil }
            value = (value << 8) | UInt32(byte)
        }
        return value
    }

    /// IPv4 addresses assigned to this Mac's own interfaces (host byte order).
    static func localIPv4Addresses() -> Set<UInt32> {
        var result = Set<UInt32>()
        var list: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&list) == 0 else { return result }
        defer { freeifaddrs(list) }
        var cursor = list
        while let entry = cursor {
            if let address = entry.pointee.ifa_addr, Int32(address.pointee.sa_family) == AF_INET {
                let raw = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    $0.pointee.sin_addr.s_addr
                }
                result.insert(UInt32(bigEndian: raw))
            }
            cursor = entry.pointee.ifa_next
        }
        return result
    }

    // MARK: Per-connection handling

    private func handle(_ fd: Int32) {
        defer { untrackAndClose(fd) }
        guard let head = readHead(fd), let parsed = parseHead(head) else { return }
        let (requestLine, _) = parsed
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])

        if method == "CONNECT" {
            handleConnect(fd, hostPort: target)
        } else if method == "GET" || method == "HEAD" {
            serveLocalPage(fd, target: target, headOnly: method == "HEAD")
        } else {
            // Plain-HTTP proxying is not offered: nothing this tool needs travels unencrypted.
            writeAll(fd, plainStatus(405, "Method Not Allowed"))
        }
    }

    private func handleConnect(_ fd: Int32, hostPort: String) {
        let (rawHost, portText) = splitHostPort(hostPort)
        var host = rawHost.lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())   // IPv6 literal
        }
        guard portText == "443", isPlausibleHost(host) else {
            writeAll(fd, plainStatus(403, "Forbidden"))
            logOnce("Refused a tunnel to \(MitmProxy.printable(hostPort)): only HTTPS on port 443 is proxied.")
            return
        }
        if CertificateAuthority.interceptHosts.contains(host) {
            intercept(fd, host: host)
        } else {
            tunnel(fd, host: host)
        }
    }

    /// Text taken from the network is cut down to short printable ASCII before it is logged.
    static func printable(_ text: String, limit: Int = 80) -> String {
        var out = ""
        for scalar in text.unicodeScalars where scalar.value >= 0x20 && scalar.value < 0x7F {
            out.unicodeScalars.append(scalar)
            if out.unicodeScalars.count >= limit { break }
        }
        return out
    }

    private func isPlausibleHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.utf8.count <= 253 else { return false }
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789-.:")
        return host.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    // MARK: Interception (api.authy.com only)

    private func intercept(_ fd: Int32, host: String) {
        guard writeAll(fd, Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)) else { return }
        guard let ctx = makeServerSSLContext(host: host, fd: fd) else { return }
        defer { SSLClose(ctx) }

        // The IO callbacks block until they have what was asked for, so one call normally
        // completes the handshake; the bounded retry only covers a spurious would-block.
        var status = SSLHandshake(ctx)
        var retries = 0
        while status == errSSLWouldBlock && retries < 200 {
            usleep(1_000)
            retries += 1
            status = SSLHandshake(ctx)
        }
        guard status == noErr else {
            onLog?("TLS handshake with the iPhone failed (\(status)) for \(host). Is the AuthyMigrator certificate installed and fully trusted?")
            return
        }
        serveOneRequest(ctx, host: host)
    }

    /// Reads exactly one request, forwards it, relays the response, and lets the connection
    /// close. Every response says `Connection: close`, so the phone opens a new one next time.
    private func serveOneRequest(_ ctx: SSLContext, host: String) {
        // 1. Request head, bounded, keeping any body bytes that arrived in the same record.
        var buffer = Data()
        var terminator: Range<Data.Index>? = nil
        while terminator == nil {
            guard buffer.count <= MitmProxy.maxHeadBytes, let chunk = readTLS(ctx) else { return }
            buffer.append(chunk)
            terminator = buffer.range(of: MitmProxy.headTerminator)
        }
        guard let headEnd = terminator,
              let (requestLine, headers) = tryHead(buffer.subdata(in: 0..<headEnd.lowerBound)) else {
            respond(ctx, 400)
            return
        }
        let parts = requestLine.split(separator: " ")
        guard parts.count == 3 else { respond(ctx, 400); return }
        let method = String(parts[0]).uppercased()
        let target = String(parts[1])

        // 2. Only origin-form targets on the intercepted host are forwarded. An absolute URL or
        //    a crafted path must not be able to point the upstream request at another server.
        guard target.hasPrefix("/"), !target.hasPrefix("//"),
              let url = URL(string: "https://\(host)\(target)"),
              url.scheme == "https", url.host?.lowercased() == host,
              url.port == nil, url.user == nil else {
            respond(ctx, 400)
            logOnce("Refused a request whose target was not a plain path on \(host).")
            return
        }

        // 3. The body must arrive whole. A request we cannot frame, or one that is cut short,
        //    is dropped rather than forwarded, so a broken upload can never reach Authy as a
        //    different (truncated) write.
        guard headers["transfer-encoding"] == nil else {
            respond(ctx, 501)
            onLog?("Refused a chunked request to \(host); nothing was sent to Authy.")
            return
        }
        var expected = 0
        if let lengthText = headers["content-length"] {
            guard let length = Int(lengthText), length >= 0, length <= MitmProxy.maxBodyBytes else {
                respond(ctx, 400)
                return
            }
            expected = length
        }
        var body = Data(buffer.subdata(in: headEnd.upperBound..<buffer.count))
        guard body.count <= expected else { respond(ctx, 400); return }
        if expected > body.count, (headers["expect"] ?? "").lowercased().contains("100-continue") {
            writeTLS(ctx, Data("HTTP/1.1 100 Continue\r\n\r\n".utf8))
        }
        while body.count < expected {
            guard let chunk = readTLS(ctx, count: min(16_384, expected - body.count)) else {
                onLog?("A request to \(host) was cut off before it was complete; nothing was sent to Authy.")
                return
            }
            body.append(chunk)
        }

        // 4. Forward unchanged, look at the answer, relay it.
        let (status, responseHeaders, responseBody) = forwardUpstream(
            method: method, url: url, headers: headers, body: body)
        var tokenCount = 0
        if (200..<300).contains(status) {
            let tokens = TokenScanner.extractTokens(from: responseBody)
            tokenCount = tokens.count
            if !tokens.isEmpty { onTokens?(tokens) }
        }
        // One line per intercepted request: method, path without its query string (the query
        // carries device credentials), status, and how many tokens the answer held.
        let pathOnly = String(target.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
        onLog?("\(method) \(MitmProxy.printable(pathOnly)) -> \(status), \(tokenCount) token(s)")
        if pathOnly.hasSuffix("/authenticator_tokens") {
            // Structure only (key names and counts), to show why a token list came back empty.
            onLog?("  token list shape: \(MitmProxy.printable(TokenScanner.describeShape(of: responseBody), limit: 600))")
        }
        writeTLS(ctx, serializeResponse(status: status, headers: responseHeaders,
                                        body: responseBody, headOnly: method == "HEAD"))
    }

    private func respond(_ ctx: SSLContext, _ status: Int) {
        writeTLS(ctx, serializeResponse(status: status, headers: [:], body: Data()))
    }

    // MARK: Local pages (CA download + instructions) served over plain HTTP

    private func serveLocalPage(_ fd: Int32, target: String, headOnly: Bool) {
        var requestPath = target
        if let idx = requestPath.range(of: "://") {
            requestPath = String(requestPath[requestPath.index(idx.lowerBound, offsetBy: 3)...])
            if let slash = requestPath.firstIndex(of: "/") {
                requestPath = String(requestPath[slash...])
            } else {
                requestPath = "/"
            }
        }

        let status: Int
        let contentType: String
        let body: Data
        if requestPath == "/" || requestPath.isEmpty {
            status = 200; contentType = "text/html; charset=utf-8"
            let shownAddress = bindAddress != 0
                ? MitmProxy.dotted(bindAddress)
                : (SystemInfo.localIPAddress() ?? "this Mac")
            body = indexHTML(macIP: shownAddress, port: Int(port))
        } else if requestPath == "/ca.der" {
            status = 200; contentType = "application/x-x509-ca-cert"
            body = ca.certificateDER
        } else if requestPath == "/ca.pem" {
            status = 200; contentType = "application/x-pem-file"
            body = CertificateAuthority.pemEncode(ca.certificateDER, label: "CERTIFICATE")
        } else if requestPath.hasPrefix("/mobileconfig") {
            status = 200; contentType = "application/x-apple-aspen-config"
            body = ca.mobileconfig()
        } else {
            status = 404; contentType = "text/plain"; body = Data("Not found".utf8)
        }
        let headers = ["Content-Type": contentType, "Cache-Control": "no-store"]
        writeAll(fd, serializeResponse(status: status, headers: headers, body: body, headOnly: headOnly))
    }

    private func indexHTML(macIP: String, port: Int) -> Data {
        let html = """
        <!doctype html><html><head><meta name="viewport" content="width=device-width">
        <title>AuthyMigrator</title></head>
        <body style="font-family:-apple-system;padding:24px;max-width:640px;margin:auto">
        <h1>AuthyMigrator is running</h1>
        <p>The proxy is listening on <b>\(macIP):\(port)</b>.</p>
        <ol>
          <li>Install the certificate: <a href="/mobileconfig.mobileconfig">one-click profile</a>, or download
              <a href="/ca.der">ca.der</a>, AirDrop it to the iPhone, tap to install.</li>
          <li>Before trusting it, compare its SHA-256 fingerprint with the one shown in the
              AuthyMigrator window on the Mac. This page is plain HTTP, so that comparison is what
              proves the certificate came from your Mac.</li>
          <li>On the iPhone: Settings &rarr; Wi-Fi &rarr; (i) next to your network &rarr; Configure Proxy &rarr; Manual,
              server \(macIP), port \(port).</li>
          <li>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable full trust.</li>
          <li>Test the link: open <a href="https://api.authy.com">https://api.authy.com</a> in Safari. A short
              "Welcome to the production authy API" message means the proxy and certificate work.</li>
          <li>Sign in to Authy while capture is running (delete and reinstall Authy if it is already signed in). The full backup is only sent at sign-in. Tokens then appear in the Mac app.</li>
          <li>When you are done: turn the proxy off again and remove the AuthyMigrator profile
              (Settings &rarr; General &rarr; VPN &amp; Device Management).</li>
        </ol>
        </body></html>
        """
        return Data(html.utf8)
    }

    /// Pairs a certificate with its private key without going through the keychain.
    /// `SecIdentityCreate` ships in Security.framework on every supported macOS, but only
    /// recent SDKs declare it, so it is looked up by name to keep the project building with
    /// older Command Line Tools.
    static func makeIdentity(certificate: SecCertificate, key: SecKey) -> SecIdentity? {
        typealias Create = @convention(c) (CFAllocator?, SecCertificate, SecKey) -> Unmanaged<SecIdentity>?
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "SecIdentityCreate") else {
            return nil
        }
        return unsafeBitCast(symbol, to: Create.self)(nil, certificate, key)?.takeRetainedValue()
    }

    // MARK: Plain tunnel for every other host

    private func tunnel(_ fd: Int32, host: String) {
        guard let remote = connectPublic(host: host, port: 443) else {
            writeAll(fd, plainStatus(502, "Bad Gateway"))
            return
        }
        configureSocket(remote, timeoutSeconds: 120)
        configureSocket(fd, timeoutSeconds: 120)
        track(remote)
        defer { untrackAndClose(remote) }

        guard writeAll(fd, Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8)) else { return }
        let otherDirection = DispatchSemaphore(value: 0)
        Thread.detachNewThread { [weak self] in
            self?.pipeFD(from: remote, to: fd)
            otherDirection.signal()
        }
        pipeFD(from: fd, to: remote)
        otherDirection.wait()
    }

    private func pipeFD(from src: Int32, to dst: Int32) {
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = recv(src, &buffer, buffer.count, 0)
            if n < 0 {
                let code = errno
                if code == EINTR { continue }
                // A receive timeout on an idle but healthy tunnel is only a chance to notice
                // that capture was stopped.
                if code == EAGAIN && isRunning() { continue }
                break
            }
            if n == 0 { break }
            if !writeAll(dst, Data(buffer[0..<n])) { break }
        }
        // Pass the end of stream on, so the opposite direction finishes too.
        shutdown(dst, SHUT_WR)
        shutdown(src, SHUT_RD)
    }

    /// Resolves `host` and connects only to addresses on the public internet. Each candidate
    /// is vetted and then connected to by address, so a name cannot be swapped for an internal
    /// address between the check and the connection.
    private func connectPublic(host: String, port: UInt16) -> Int32? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var info: UnsafeMutablePointer<addrinfo>? = nil
        guard getaddrinfo(host, String(port), &hints, &info) == 0 else { return nil }
        defer { if let i = info { freeaddrinfo(i) } }

        var refusedPrivate = false
        var ptr: UnsafeMutablePointer<addrinfo>? = info
        while let cur = ptr {
            ptr = cur.pointee.ai_next
            guard let address = cur.pointee.ai_addr else { continue }
            guard MitmProxy.isPublic(address) else { refusedPrivate = true; continue }
            let fd = socket(cur.pointee.ai_family, cur.pointee.ai_socktype, cur.pointee.ai_protocol)
            if fd < 0 { continue }
            if connect(fd, address, cur.pointee.ai_addrlen) == 0 { return fd }
            close(fd)
        }
        if refusedPrivate {
            logOnce("Refused a tunnel to \(host): it resolves to a private or local address.")
        }
        return nil
    }

    @discardableResult
    private func writeAll(_ fd: Int32, _ data: Data) -> Bool {
        var complete = true
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let n = send(fd, base.advanced(by: offset), raw.count - offset, 0)
                if n < 0 && errno == EINTR { continue }
                if n <= 0 { complete = false; break }
                offset += n
            }
        }
        return complete
    }

    private func plainStatus(_ status: Int, _ reason: String) -> Data {
        Data("HTTP/1.1 \(status) \(reason)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".utf8)
    }

    // MARK: Upstream forwarding (URLSession on our own thread)

    private final class UpstreamResult {
        var status = 502
        var headers: [String: String] = [:]
        var body = Data()
    }

    private func forwardUpstream(method: String, url: URL, headers: [String: String], body: Data) -> (Int, [String: String], Data) {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        if !body.isEmpty { request.httpBody = body }
        for (key, value) in headers where !MitmProxy.hopByHopRequestHeaders.contains(key) {
            request.setValue(value, forHTTPHeaderField: key)
        }

        let semaphore = DispatchSemaphore(value: 0)
        let result = UpstreamResult()
        let task = upstream.dataTask(with: request, completionHandler: { data, response, _ in
            defer { semaphore.signal() }
            if let http = response as? HTTPURLResponse {
                result.status = http.statusCode
                for (key, value) in http.allHeaderFields {
                    result.headers[String(describing: key)] = "\(value)"
                }
            }
            if let data = data { result.body = data }
        })
        task.resume()
        // The session's own limits (30 s idle, 60 s total) end the task first; this is a backstop.
        if semaphore.wait(timeout: .now() + 65) == .timedOut {
            // Give up cleanly instead of letting the request finish behind the phone's back.
            task.cancel()
            return (504, [:], Data())
        }
        return (result.status, result.headers, result.body)
    }

    private func serializeResponse(status: Int, headers: [String: String], body: Data, headOnly: Bool = false) -> Data {
        var out = "HTTP/1.1 \(status) OK\r\n".data(using: .isoLatin1) ?? Data()
        for (key, value) in headers where !value.isEmpty {
            let lower = key.lowercased()
            // A HEAD response describes a body it does not send, so its real length is kept.
            let keepLength = headOnly && lower == "content-length"
            if !keepLength && MitmProxy.staleResponseHeaders.contains(lower) {
                continue
            }
            // A header that carries a line break could smuggle a second header; drop it.
            let headerText = key + value
            if headerText.contains("\r") || headerText.contains("\n") {
                continue
            }
            out.append("\(key): \(value)\r\n".data(using: .isoLatin1) ?? Data("\(key): \(value)\r\n".utf8))
        }
        if !headOnly {
            out.append(Data("Content-Length: \(body.count)\r\n".utf8))
        }
        out.append(Data("Connection: close\r\n\r\n".utf8))
        if !headOnly {
            out.append(body)
        }
        return out
    }

    // MARK: TLS socket helpers (SecureTransport with blocking BSD-socket IO funcs)

    private func makeServerSSLContext(host: String, fd: Int32) -> SSLContext? {
        guard let ctx = SSLCreateContext(nil, .serverSide, .streamType), !host.isEmpty else { return nil }

        guard let leafIssued = try? ca.issueLeaf(dnsNames: [host]) else {
            onLog?("Could not issue a certificate for \(host)."); return nil
        }
        guard let leafCert = SecCertificateCreateWithData(nil, leafIssued.cert as CFData),
              let identity = MitmProxy.makeIdentity(certificate: leafCert, key: leafIssued.key),
              let caCert = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) else {
            onLog?("Could not build a TLS identity for \(host)."); return nil
        }

        // The socket travels to the callbacks as the connection reference (descriptor + 1, so
        // it is never a null pointer). SecureTransport asks for an exact number of bytes and
        // treats "no error" as "all of them", so both callbacks loop until they have moved
        // everything or the connection has failed.
        let readFn: SSLReadFunc = { connection, dataPtr, lengthPtr in
            let socketFD = Int32(Int(bitPattern: connection) - 1)
            let wanted = lengthPtr.pointee
            var received = 0
            while received < wanted {
                let n = recv(socketFD, dataPtr.advanced(by: received), wanted - received, 0)
                if n > 0 { received += n; continue }
                if n < 0 && errno == EINTR { continue }
                lengthPtr.pointee = received
                return n == 0 ? errSSLClosedGraceful : errSSLClosedAbort
            }
            lengthPtr.pointee = received
            return noErr
        }
        let writeFn: SSLWriteFunc = { connection, dataPtr, lengthPtr in
            let socketFD = Int32(Int(bitPattern: connection) - 1)
            let total = lengthPtr.pointee
            var sent = 0
            while sent < total {
                let n = send(socketFD, dataPtr.advanced(by: sent), total - sent, 0)
                if n > 0 { sent += n; continue }
                if n < 0 && errno == EINTR { continue }
                break
            }
            lengthPtr.pointee = sent
            return sent == total ? noErr : errSSLClosedAbort
        }

        let chain: [AnyObject] = [identity, caCert]
        guard SSLSetCertificate(ctx, chain as CFArray) == noErr,
              SSLSetProtocolVersionMin(ctx, .tlsProtocol12) == noErr,
              SSLSetIOFuncs(ctx, readFn, writeFn) == noErr,
              SSLSetConnection(ctx, UnsafeRawPointer(bitPattern: Int(fd) + 1)) == noErr else {
            onLog?("Could not configure TLS for \(host)."); return nil
        }
        return ctx
    }

    private func readTLS(_ ctx: SSLContext, count: Int = 16_384) -> Data? {
        guard count > 0 else { return nil }
        var buffer = [UInt8](repeating: 0, count: count)
        var processed = 0
        let status = SSLRead(ctx, &buffer, count, &processed)
        guard status == noErr || status == errSSLWouldBlock, processed > 0, processed <= count else {
            return nil
        }
        return Data(buffer[0..<processed])
    }

    @discardableResult
    private func writeTLS(_ ctx: SSLContext, _ data: Data) -> Bool {
        var complete = true
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                var processed = 0
                let status = SSLWrite(ctx, base.advanced(by: offset), raw.count - offset, &processed)
                // Any failure ends the attempt: retrying a dead connection would spin forever.
                if status != noErr || processed <= 0 { complete = false; break }
                offset += processed
            }
        }
        return complete
    }

    // MARK: HTTP request-head reading + parsing

    private func readHead(_ fd: Int32) -> Data? {
        var head = [UInt8]()
        var chunk: UInt8 = 0
        while head.count < MitmProxy.maxHeadBytes {
            let n = recv(fd, &chunk, 1, 0)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 { break }
            head.append(chunk)
            if head.count >= 4 &&
                head.suffix(4).elementsEqual([UInt8]("\r\n\r\n".utf8)) {
                return Data(head)
            }
        }
        return nil
    }

    private func parseHead(_ head: Data) -> (String, [String: String])? {
        guard let parsed = tryHead(head), !parsed.0.isEmpty else { return nil }
        return parsed
    }

    /// Parses a request line and headers (names lower-cased). Returns nil for a head that
    /// carries two different Content-Length values, which has no safe interpretation.
    private func tryHead(_ head: Data) -> (String, [String: String])? {
        guard let text = String(data: head, encoding: .isoLatin1) else { return nil }
        var lines = text.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return nil }
        let requestLine = lines.removeFirst()
        var headers: [String: String] = [:]
        for line in lines where !line.isEmpty {
            if let colon = line.firstIndex(of: ":") {
                let key = String(line[line.startIndex..<colon]).lowercased()
                let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
                if key == "content-length", let existing = headers[key], existing != value {
                    return nil
                }
                headers[key] = value
            }
        }
        return (requestLine, headers)
    }

    // MARK: Host helpers

    private func splitHostPort(_ hostPort: String) -> (String, String) {
        if let colon = hostPort.lastIndex(of: ":") {
            return (String(hostPort[hostPort.startIndex..<colon]),
                    String(hostPort[hostPort.index(after: colon)...]))
        }
        return (hostPort, "443")
    }
}

/// Hands every redirect back to the caller instead of following it.
private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask,
                    willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
