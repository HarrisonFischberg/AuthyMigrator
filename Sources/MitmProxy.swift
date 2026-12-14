import Foundation
import Security
import Darwin

/// Minimal built-in MITM proxy. The iPhone points its Wi-Fi HTTP proxy at this Mac;
/// requests to Authy hosts are TLS-terminated with per-host leaf certs signed by our CA,
/// the backup JSON is scanned for tokens, and everything else is tunneled through.
final class MitmProxy {
    private let port: UInt16
    private let ca: CertificateAuthority
    private var listenFD: Int32 = -1
    private let stateLock = NSLock()
    private var running = false

    var onLog: ((String) -> Void)?
    var onTokens: (([AuthyToken]) -> Void)?

    init(port: UInt16, ca: CertificateAuthority) {
        self.port = port
        self.ca = ca
    }

    // MARK: Lifecycle

    func start() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { throw posixError(errno) }
        var yes: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr.s_addr = 0 // INADDR_ANY
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindRC == 0 else { close(fd); throw posixError(errno) }
        guard listen(fd, 16) == 0 else { close(fd); throw posixError(errno) }

        stateLock.lock(); running = true; listenFD = fd; stateLock.unlock()
        DispatchQueue.global().async { [weak self] in self?.acceptLoop() }
    }

    func stop() {
        stateLock.lock(); running = false; let fd = listenFD; listenFD = -1; stateLock.unlock()
        if fd >= 0 { close(fd) }
    }

    private func acceptLoop() {
        while true {
            stateLock.lock(); let isRunning = running; stateLock.unlock()
            guard isRunning else { return }
            var client = sockaddr_in()
            var len = socklen_t(MemoryLayout<sockaddr_in>.size)
            let cfd = withUnsafeMutablePointer(to: &client) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    accept(listenFD, $0, &len)
                }
            }
            if cfd < 0 { usleep(50_000); continue }
            DispatchQueue.global().async { [weak self] in
                Thread.current.threadDictionary["authymigrator.fd"] = Int(cfd)
                self?.handle(cfd)
            }
        }
    }

    private func posixError(_ code: Int32) -> NSError {
        NSError(domain: NSPOSIXErrorDomain, code: Int(code),
                userInfo: [NSLocalizedDescriptionKey: String(cString: strerror(code))])
    }

    // MARK: Per-connection handling

    private func handle(_ fd: Int32) {
        defer { close(fd) }
        guard let head = readHead(fd), let parsed = parseHead(head) else { return }
        let (requestLine, headers) = parsed
        let parts = requestLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0])
        let target = String(parts[1])

        if method == "CONNECT" {
            handleConnect(fd, hostPort: target, headers: headers)
        } else if isAuthyHost(urlHost(target)), let schemeHost = urlSchemeAndHost(target) {
            // Plain-HTTP request for an Authy URL (rare): forward and scan.
            forwardPlain(fd, method: method, absoluteURL: schemeHost, headers: headers)
        } else {
            serveLocalPage(fd, target: target, headers: headers)
        }
    }

    private func handleConnect(_ fd: Int32, hostPort: String, headers: [String: String]) {
        let (host, portStr) = splitHostPort(hostPort)
        guard isAuthyHost(host) else {
            tunnel(fd, host: host, port: UInt16(portStr) ?? 443)
            return
        }

        // Tell the client the tunnel is up.
        writeAll(fd, Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))

        guard let ctx = makeServerSSLContextForHost(host) else { onLog?("TLS context failed for \(host)"); return }
        Thread.current.threadDictionary["authymigrator.fd"] = Int(fd)

        // Our IO callbacks are blocking, so one handshake call completes; retry only if it reports would-block.
        var status = SSLHandshake(ctx)
        while status == errSSLWouldBlock {
            usleep(1_000)
            status = SSLHandshake(ctx)
        }
        guard status == noErr else {
            onLog?("TLS handshake failed (\(status)) for \(host)")
            return
        }

        // Serve requests over the decrypted stream until it closes.
        while true {
            guard let head = readTLSSocket(ctx), !head.isEmpty,
                  let (requestLine, headers) = tryHead(head) else { break }
            let parts = requestLine.split(separator: " ")
            guard parts.count >= 2 else { break }
            let method = String(parts[0].uppercased())

            var body = Data()
            if let lengthText = headers["content-length"], let length = Int(lengthText), length > 0 {
                var received = Data()
                while received.count < length, let chunk = readTLSSocket(ctx, count: min(4096, length - received.count)) {
                    received.append(chunk)
                }
                guard !received.isEmpty else { break }
                body = received
            }

            let urlText = parts[1].hasPrefix("http") ? String(parts[1]) : "https://\(host)\(parts[1])"
            let (respStatus, respHeaders, respBody) = forwardUpstream(method: method, urlString: urlText, headers: headers, body: body)

            for token in TokenScanner.extractTokens(from: respBody) {
                onTokens?([token])
            }

            writeTLSSocket(ctx, serializeResponse(status: respStatus, headers: respHeaders, body: respBody))
            if (headers["connection"] ?? "").lowercased() == "close" || respStatus >= 500 { break }
        }
    }
    // MARK: Local pages (CA download + instructions) served over plain HTTP

    private func serveLocalPage(_ fd: Int32, target: String, headers: [String: String]) {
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
            body = indexHTML(macIP: SystemInfo.localIPAddress() ?? "this Mac", port: Int(port))
        } else if requestPath == "/ca.der" {
            status = 200; contentType = "application/x-x509-ca-cert"
            body = ca.certificateDER
        } else if requestPath == "/ca.pem" {
            status = 200; contentType = "application/x-pem-file"
            body = CertificateAuthority.pemEncode(ca.certificateDER, label: "CERTIFICATE")
        } else if requestPath.hasPrefix("/mobileconfig") {
            status = 200; contentType = "application/x-apple-aspen-config"
            body = CertificateAuthority.mobileconfigPEM()
        } else {
            status = 404; contentType = "text/plain"; body = Data("Not found".utf8)
        }
        writeAll(fd, serializeResponse(status: status, headers: ["Content-Type": contentType], body: body))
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
          <li>On the iPhone: Settings &rarr; Wi-Fi &rarr; (i) next to your network &rarr; Configure Proxy &rarr; Manual,
              server \(macIP), port \(port).</li>
          <li>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable full trust.</li>
          <li>Open Authy and let it sync. Tokens appear in the Mac app automatically.</li>
        </ol>
        </body></html>
        """
        return Data(html.utf8)
    }

    // MARK: Plain tunnel for non-Authy hosts

    private func tunnel(_ fd: Int32, host: String, port remotePort: UInt16) {
        guard let remote = connectTCPIP(host: host, port: remotePort) else {
            writeAll(fd, Data("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n".utf8))
            return
        }
        writeAll(fd, Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
        let group = DispatchGroup()
        group.enter(); DispatchQueue.global().async { self.pipeFD(from: fd, to: remote); group.leave() }
        group.enter(); DispatchQueue.global().async { self.pipeFD(from: remote, to: fd); group.leave() }
        group.wait()
        close(remote)
    }

    private func pipeFD(from src: Int32, to dst: Int32) {
        var buffer = [UInt8](repeating: 0, count: 16_384)
        while true {
            let n = recv(src, &buffer, buffer.count, 0)
            if n <= 0 { break }
            writeAll(dst, Data(buffer[0..<n]))
        }
    }

    private func connectTCPIP(host: String, port: UInt16) -> Int32? {
        var info: UnsafeMutablePointer<addrinfo>? = nil
        guard getaddrinfo(host, String(port), nil, &info) == 0 else { return nil }
        var ptr: UnsafeMutablePointer<addrinfo>? = info
        defer { if let i = info { freeaddrinfo(i) } }
        while let cur = ptr {
            let fd = socket(cur.pointee.ai_family, cur.pointee.ai_socktype, 0)
            if fd >= 0 {
                if connect(fd, cur.pointee.ai_addr, cur.pointee.ai_addrlen) == 0 { return fd }
                close(fd)
            }
            ptr = cur.pointee.ai_next
        }
        return nil
    }

    private func writeAll(_ fd: Int32, _ data: Data) {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var offset = 0
            while offset < raw.count {
                let n = send(fd, base.advanced(by: offset), raw.count - offset, 0)
                if n <= 0 { break }
                offset += n
            }
        }
    }

    // MARK: Upstream forwarding (URLSession on our own thread)

    private func forwardUpstream(method: String, urlString: String, headers: [String: String], body: Data) -> (Int, [String: String], Data) {
        guard let url = URL(string: urlString) else { return (400, [:], Data()) }
        var request = URLRequest(url: url)
        request.httpMethod = method
        if !body.isEmpty { request.httpBody = body }
        for (key, value) in headers {
            switch key.lowercased() {
            case "host", "content-length", "connection", "accept-encoding", "proxy-connection": continue
            default: request.setValue(value, forHTTPHeaderField: key)
            }
        }
        let semaphore = DispatchSemaphore(value: 0)
        var respStatus = 502
        var respHeaders: [String: String] = [:]
        var respBody = Data()
        URLSession.shared.dataTask(with: request, completionHandler: { data, response, _ in
            defer { semaphore.signal() }
            if let http = response as? HTTPURLResponse {
                respStatus = http.statusCode
                for (key, value) in http.allHeaderFields { respHeaders[String(describing: key)] = "\(value)" }
            }
            if let data = data { respBody = data }
        }).resume()
        _ = semaphore.wait(timeout: .now() + 30)
        return (respStatus, respHeaders, respBody)
    }

    private func forwardPlain(_ fd: Int32, method: String, absoluteURL: String, headers: [String: String]) {
        let (status, respHeaders, body) = forwardUpstream(method: method, urlString: absoluteURL, headers: headers, body: Data())
        for token in TokenScanner.extractTokens(from: body) { onTokens?([token]) }
        writeAll(fd, serializeResponse(status: status, headers: respHeaders, body: body))
    }

    private func serializeResponse(status: Int, headers: [String: String], body: Data) -> Data {
        var out = "HTTP/1.1 \(status) OK\r\n".data(using: .isoLatin1) ?? Data()
        var merged = headers
        let lowerKeys = Set(merged.keys.map { $0.lowercased() })
        if !lowerKeys.contains("content-length") { merged["Content-Length"] = String(body.count) }
        if !lowerKeys.contains("connection") { merged["Connection"] = "close" }
        for (key, value) in merged where !value.isEmpty {
            out.append("\(key): \(value)\r\n".data(using: .isoLatin1) ?? Data())
        }
        out.append(Data("\r\n".utf8))
        out.append(body)
        return out
    }

    // MARK: TLS socket helpers (SecureTransport with blocking BSD-socket IO funcs)

    private func makeServerSSLContextForHost(_ host: String) -> SSLContext? {
        guard let ctx = SSLCreateContext(nil, .serverSide, .streamType),
              !host.isEmpty else { return nil }

        guard let leafIssued = try? ca.issueLeaf(dnsNames: [host]) else {
            onLog?("[dbg] issueLeaf failed for \(host)"); return nil
        }
        let leafDER = leafIssued.cert
        guard !leafDER.isEmpty else { onLog?("[dbg] empty leaf"); return nil }
        guard let leafCert = SecCertificateCreateWithData(nil, leafDER as CFData) else {
            onLog?("[dbg] SecCertificateCreateWithData failed (\(leafDER.count) bytes)"); return nil
        }
        guard let identity = SecIdentityCreate(nil, leafCert, leafIssued.key) else {
            onLog?("[dbg] SecIdentityCreate failed"); return nil
        }
        if let caCert = SecCertificateCreateWithData(nil, ca.certificateDER as CFData) {
            let objects: [AnyObject] = [identity, caCert]
            let rc = SSLSetCertificate(ctx, objects as CFArray)
            if rc != noErr { onLog?("[dbg] SSLSetCertificate w/CA failed \(rc)"); return nil }
        } else {
            onLog?("[dbg] CA cert parse failed")
            let objects: [AnyObject] = [identity]
            let rc = SSLSetCertificate(ctx, objects as CFArray)
            if rc != noErr { onLog?("[dbg] SSLSetCertificate leaf-only failed \(rc)"); return nil }
        }

        let readFn: SSLReadFunc = { _, dataPtr, lengthPtr in
            guard let fdValue = Thread.current.threadDictionary["authymigrator.fd"] as? Int else { return errSecUnimplemented }
            var requested = max(1, lengthPtr.pointee)
            let n = recv(Int32(fdValue), dataPtr, requested, 0)
            if n > 0 { lengthPtr.pointee = n; return noErr }
            lengthPtr.pointee = 0
            return n == 0 ? errSSLClosedGraceful : errSSLClosedAbort
        }
        let writeFn: SSLWriteFunc = { _, dataPtr, lengthPtr in
            guard let fdValue = Thread.current.threadDictionary["authymigrator.fd"] as? Int else { return errSecUnimplemented }
            let total = lengthPtr.pointee
            var remaining = total
            var sent = 0
            while remaining > 0 {
                let n = send(Int32(fdValue), UnsafeRawPointer(dataPtr).advanced(by: sent), remaining, 0)
                if n <= 0 { break }
                sent += n; remaining -= n
            }
            lengthPtr.pointee = sent
            return sent == total ? noErr : errSSLWouldBlock
        }
        SSLSetIOFuncs(ctx, readFn, writeFn)

        return ctx
    }

    private func readTLSSocket(_ ctx: SSLContext, count: Int = 16_384) -> Data? {
        var buffer = [UInt8](repeating: 0, count: count)
        return buffer.withUnsafeMutableBytes { raw -> Data? in
            guard let base = raw.baseAddress else { return nil }
            var processed = 0
            let status = SSLRead(ctx, base, count, &processed)
            let cap = count
            guard (status == noErr || status == errSSLWouldBlock), processed > 0 else { return nil }
            return Data(bytes: base, count: min(processed, cap))
        }
    }

    private func writeTLSSocket(_ ctx: SSLContext, _ data: Data) {
        var offset = 0
        while offset < data.count {
            let status: OSStatus = data.withUnsafeBytes { raw -> OSStatus in
                guard let base = raw.baseAddress else { return errSSLInternal }
                var processed = 0
                let st = SSLWrite(ctx, base.advanced(by: offset), data.count - offset, &processed)
                if st == noErr && processed > 0 { offset += processed; return noErr }
                return st
            }
            guard status != noErr else { continue }
            usleep(2_000)
        }
    }

    // MARK: HTTP request-head reading + parsing

    private func readHead(_ fd: Int32) -> Data? {
        var head = [UInt8]()
        var chunk: UInt8 = 0
        while head.count < 65_536 {
            let n = recv(fd, &chunk, 1, 0)
            if n <= 0 { break }
            head.append(chunk)
            if head.count >= 4 &&
                head.suffix(4).elementsEqual([UInt8]("\r\n\r\n".utf8)) {
                return Data(head)
            }
        }
        return head.isEmpty ? nil : Data(head)
    }

    private func parseHead(_ head: Data) -> (String, [String: String])? {
        guard let parsed = tryHead(head), !parsed.0.isEmpty else { return nil }
        return parsed
    }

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
                headers[key] = value
            }
        }
        return (requestLine, headers)
    }

    // MARK: Host helpers

    private func isAuthyHost(_ host: String) -> Bool {
        let lower = host.lowercased()
        return lower == "authy.com" || lower.hasSuffix(".authy.com")
            || lower == "twilio.com" || lower.hasSuffix(".twilio.com")
    }

    private func splitHostPort(_ hostPort: String) -> (String, String) {
        if let colon = hostPort.lastIndex(of: ":") {
            return (String(hostPort[hostPort.startIndex..<colon]),
                    String(hostPort[hostPort.index(after: colon)...]))
        }
        return (hostPort, "443")
    }

    private func urlHost(_ urlString: String) -> String {
        var host = urlString
        if let schemeEnd = host.range(of: "://") {
            host = String(host[schemeEnd.upperBound...])
        }
        if let slash = host.firstIndex(of: "/") {
            host = String(host[host.startIndex..<slash])
        }
        if let at = host.lastIndex(of: "@") {
            host = String(host[host.index(after: at)...])
        }
        if let colon = host.lastIndex(of: ":") {
            host = String(host[host.startIndex..<colon])
        }
        return host.lowercased()
    }

    private func urlSchemeAndHost(_ urlString: String) -> String? {
        guard let url = URL(string: urlString), url.host != nil else { return nil }
        return "\(url.scheme ?? "https")://\(url.host!)" + (url.port.map { ":\($0)" } ?? "")
    }
}
