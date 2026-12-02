package dev.sorane.send

import java.net.InetAddress
import java.net.URI

/**
 * SSRF guard for outbound discovery and sender-hosted blob URLs.
 * Rejects non-HTTPS schemes, userinfo, non-default ports, and private/loopback/link-local IPs.
 */
object SsrfGuard {
    fun validateHttpsUrl(rawUrl: String) {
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
        val host = uri.host?.lowercase()
            ?: throw SendException("URL missing host: $rawUrl")
        if (uri.port != -1 && uri.port != 443) {
            throw SendException("Non-default HTTPS port is not allowed: ${uri.port}")
        }
        if (host == "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
            throw SendException("Localhost/local domains are not allowed: $host")
        }

        val addrs = try {
            InetAddress.getAllByName(host)
        } catch (e: Exception) {
            throw SendException("Failed to resolve host: $host", e)
        }
        for (addr in addrs) {
            if (addr.isAnyLocalAddress ||
                addr.isLoopbackAddress ||
                addr.isLinkLocalAddress ||
                addr.isSiteLocalAddress ||
                addr.isMulticastAddress
            ) {
                throw SendException("Private or loopback IP rejected: ${addr.hostAddress}")
            }
        }
    }
}
