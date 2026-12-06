package dev.sorane.send

import okhttp3.Dns
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.URI
import java.net.UnknownHostException

/**
 * SSRF guard for outbound discovery and sender-hosted blob URLs.
 * Rejects non-HTTPS schemes, userinfo, non-default ports, and private/loopback/CGNAT/ULA/link-local IPs.
 */
object SsrfGuard {
    fun validateHttpsUrl(rawUrl: String): List<InetAddress> {
        val uri = try {
            URI(rawUrl)
        } catch (e: Exception) {
            throw SendException("Malformed URL: $rawUrl", e)
        }

        if (!uri.scheme.equals("https", ignoreCase = true)) {
            throw SendException("Unsafe URL scheme (must be https): ${uri.scheme}")
        }
        if (uri.userInfo != null) {
            throw SendException("URL userinfo is not allowed")
        }
        val host = uri.host?.trimEnd('.')?.lowercase()
            ?: throw SendException("URL missing host: $rawUrl")
        if (uri.port != -1 && uri.port != 443) {
            throw SendException("Non-default HTTPS port is not allowed: ${uri.port}")
        }
        if (isBlockedHostname(host)) {
            throw SendException("Localhost/local/internal domains are not allowed: $host")
        }

        val addrs = try {
            InetAddress.getAllByName(host)
        } catch (e: Exception) {
            throw SendException("Failed to resolve host: $host", e)
        }
        if (addrs.isEmpty()) {
            throw SendException("Host resolved to no addresses: $host")
        }
        for (addr in addrs) {
            if (isBlockedAddress(addr)) {
                throw SendException("Private or loopback IP rejected: ${addr.hostAddress}")
            }
        }
        return addrs.toList()
    }

    /**
     * OkHttp [Dns] wrapper that validates every resolved IP before socket connect
     * to mitigate DNS rebinding TOCTOU gaps.
     */
    fun createSafeDns(delegate: Dns = Dns.SYSTEM): Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val cleanHost = hostname.trimEnd('.').lowercase()
            if (isBlockedHostname(cleanHost)) {
                throw UnknownHostException("Blocked internal hostname: $hostname")
            }
            val addrs = delegate.lookup(hostname)
            if (addrs.isEmpty()) {
                throw UnknownHostException("No addresses resolved for: $hostname")
            }
            for (addr in addrs) {
                if (isBlockedAddress(addr)) {
                    throw UnknownHostException("Blocked non-public IP ${addr.hostAddress} for $hostname")
                }
            }
            return addrs
        }
    }

    internal fun isBlockedHostname(host: String): Boolean =
        host.isEmpty() ||
            host == "localhost" ||
            host.endsWith(".localhost") ||
            host.endsWith(".local") ||
            host.endsWith(".internal") ||
            (!host.contains('.') && !host.contains(':'))

    internal fun isBlockedAddress(addr: InetAddress): Boolean {
        if (addr.isAnyLocalAddress ||
            addr.isLoopbackAddress ||
            addr.isLinkLocalAddress ||
            addr.isSiteLocalAddress ||
            addr.isMulticastAddress
        ) {
            return true
        }
        return when (addr) {
            is Inet4Address -> isBlockedIPv4(addr.address)
            is Inet6Address -> isBlockedIPv6(addr.address)
            else -> true
        }
    }

    internal fun isBlockedIPv4(bytes: ByteArray): Boolean {
        if (bytes.size != 4) return true
        val a = bytes[0].toInt() and 0xFF
        val b = bytes[1].toInt() and 0xFF
        if (a == 0) return true                          // 0.0.0.0/8 (unspecified / current network)
        if (a == 10) return true                         // 10.0.0.0/8 (private)
        if (a == 100 && b in 64..127) return true        // 100.64.0.0/10 (CGNAT)
        if (a == 127) return true                        // 127.0.0.0/8 (loopback)
        if (a == 169 && b == 254) return true            // 169.254.0.0/16 (link-local / cloud metadata)
        if (a == 172 && b in 16..31) return true         // 172.16.0.0/12 (private)
        if (a == 192 && b == 168) return true            // 192.168.0.0/16 (private)
        if (a >= 224) return true                        // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved)
        return false
    }

    internal fun isBlockedIPv6(bytes: ByteArray): Boolean {
        if (bytes.size != 16) return true
        // ::/96 (IPv4-compatible IPv6, including :: and ::1)
        if ((0 until 12).all { bytes[it].toInt() == 0 }) return true
        // ::ffff:0:0/96 (IPv4-mapped IPv6)
        val mappedPrefix = (0 until 10).all { bytes[it].toInt() == 0 } &&
            (bytes[10].toInt() and 0xFF) == 0xFF &&
            (bytes[11].toInt() and 0xFF) == 0xFF
        if (mappedPrefix) {
            return isBlockedIPv4(bytes.copyOfRange(12, 16))
        }
        val b0 = bytes[0].toInt() and 0xFF
        val b1 = bytes[1].toInt() and 0xFF
        val b2 = bytes[2].toInt() and 0xFF
        val b3 = bytes[3].toInt() and 0xFF
        // 64:ff9b::/96 (well-known NAT64) and 64:ff9b:1::/48 (local-use NAT64)
        if (b0 == 0x00 && b1 == 0x64 && b2 == 0xFF && b3 == 0x9B) return true
        // 2002::/16 (6to4 tunneling)
        if (b0 == 0x20 && b1 == 0x02) return true
        // fc00::/7 (Unique Local Address)
        if ((b0 and 0xFE) == 0xFC) return true
        // fe80::/10 (Link-Local)
        if (b0 == 0xFE && (b1 and 0xC0) == 0x80) return true
        // fec0::/10 (deprecated Site-Local)
        if (b0 == 0xFE && (b1 and 0xC0) == 0xC0) return true
        // ff00::/8 (Multicast)
        if (b0 == 0xFF) return true
        return false
    }
}
