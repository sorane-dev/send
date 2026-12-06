// SPDX-License-Identifier: MIT OR Apache-2.0
import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// SSRF guard for outbound discovery and sender-hosted blob URLs.
/// Rejects non-HTTPS schemes, userinfo, non-default ports, and private/loopback/link-local IPs.
public enum SsrfGuard {
    private static func validateUrlSyntax(_ rawUrl: String) throws -> String {
        guard let components = URLComponents(string: rawUrl) else {
            throw SendClientError.unsafeURL("Malformed URL: \(rawUrl)")
        }
        guard let scheme = components.scheme, scheme.lowercased() == "https" else {
            throw SendClientError.unsafeURL("Unsafe URL scheme (must be https): \(components.scheme ?? "nil")")
        }
        if components.user != nil || components.password != nil {
            throw SendClientError.unsafeURL("URL userinfo is not allowed")
        }
        guard let rawHost = components.host?.lowercased(), !rawHost.isEmpty else {
            throw SendClientError.unsafeURL("URL missing host: \(rawUrl)")
        }
        let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        if host.isEmpty {
            throw SendClientError.unsafeURL("URL missing host: \(rawUrl)")
        }
        if let port = components.port, port != 443 {
            throw SendClientError.unsafeURL("Non-default HTTPS port is not allowed: \(port)")
        }
        if host == "localhost"
            || host.hasSuffix(".localhost")
            || host.hasSuffix(".local")
            || host.hasSuffix(".internal")
            || (!host.contains(".") && !host.contains(":"))
        {
            throw SendClientError.unsafeURL("Localhost/local/internal/single-label domains are not allowed: \(host)")
        }
        return host
    }

    private static func resolveAndCheckHost(_ host: String) throws {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM

        var res: UnsafeMutablePointer<addrinfo>?
        let status = getaddrinfo(host, nil, &hints, &res)
        guard status == 0, let first = res else {
            throw SendClientError.unsafeURL("Failed to resolve host: \(host)")
        }
        defer { freeaddrinfo(first) }

        var ptr: UnsafeMutablePointer<addrinfo>? = first
        while let info = ptr {
            if let sa = info.pointee.ai_addr {
                if isBlockedAddress(sa) {
                    throw SendClientError.unsafeURL("Private or loopback IP rejected for host: \(host)")
                }
            }
            ptr = info.pointee.ai_next
        }
    }

    public static func validateHttpsUrl(_ rawUrl: String) throws {
        let host = try validateUrlSyntax(rawUrl)
        try resolveAndCheckHost(host)
    }

    /// Asynchronous variant that runs blocking `getaddrinfo` on a global GCD queue
    /// instead of blocking Swift's cooperative concurrency thread pool.
    public static func validateHttpsUrlAsync(_ rawUrl: String) async throws {
        let host = try validateUrlSyntax(rawUrl)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    try resolveAndCheckHost(host)
                    continuation.resume(returning: ())
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private static func isBlockedAddress(_ sa: UnsafePointer<sockaddr>) -> Bool {
        switch Int32(sa.pointee.sa_family) {
        case AF_INET:
            return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                isBlockedIPv4(UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
            }
        case AF_INET6:
            return sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                var addr = sin6.pointee.sin6_addr
                return withUnsafeBytes(of: &addr) { raw in
                    let bytes = Array(raw)
                    return isBlockedIPv6(bytes)
                }
            }
        default:
            return true
        }
    }

    static func isBlockedIPv4(_ ip: UInt32) -> Bool {
        let a = (ip >> 24) & 0xFF
        let b = (ip >> 16) & 0xFF
        if a == 0 { return true }                         // 0.0.0.0/8 (unspecified / current network)
        if a == 10 { return true }                        // 10.0.0.0/8 (private)
        if a == 100 && (b >= 64 && b <= 127) { return true } // 100.64.0.0/10 (CGNAT)
        if a == 127 { return true }                       // 127.0.0.0/8 (loopback)
        if a == 169 && b == 254 { return true }           // 169.254.0.0/16 (link-local)
        if a == 172 && (b >= 16 && b <= 31) { return true } // 172.16.0.0/12 (private)
        if a == 192 && b == 168 { return true }           // 192.168.0.0/16 (private)
        if a >= 224 { return true }                       // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved)
        return false
    }

    static func isBlockedIPv6(_ bytes: [UInt8]) -> Bool {
        guard bytes.count == 16 else { return true }
        // ::/96 (IPv4-compatible IPv6, including :: and ::1)
        if bytes.prefix(12).allSatisfy({ $0 == 0 }) {
            return true
        }
        // ::ffff:0:0/96 (IPv4-mapped IPv6)
        if bytes.prefix(10).allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF {
            let v4 = (UInt32(bytes[12]) << 24) | (UInt32(bytes[13]) << 16) | (UInt32(bytes[14]) << 8) | UInt32(bytes[15])
            return isBlockedIPv4(v4)
        }
        // 64:ff9b::/96 (well-known NAT64) and 64:ff9b:1::/48 (local-use NAT64)
        if bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B {
            return true
        }
        // 2002::/16 (6to4 tunneling)
        if bytes[0] == 0x20 && bytes[1] == 0x02 { return true }
        // fc00::/7 (Unique Local Address)
        if (bytes[0] & 0xFE) == 0xFC { return true }
        // fe80::/10 (Link-Local)
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80 { return true }
        // fec0::/10 (deprecated Site-Local)
        if bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0xC0 { return true }
        // ff00::/8 (Multicast)
        if bytes[0] == 0xFF { return true }
        return false
    }
}
