package dev.sorane.send

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.util.Base64

/**
 * Verifier-side PKIX validator for ISO 18013-5 `x5chain` certificates against trusted IACA roots.
 */
object X5ChainVerifier {
    fun parseX509Der(der: ByteArray): X509Certificate {
        val cf = CertificateFactory.getInstance("X.509")
        return cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    fun parseX509Pem(pem: String): List<X509Certificate> {
        val cf = CertificateFactory.getInstance("X.509")
        val regex = Regex("-----BEGIN CERTIFICATE-----([\\s\\S]*?)-----END CERTIFICATE-----")
        return regex.findAll(pem).map { match ->
            val b64 = match.groupValues[1].replace(Regex("\\s+"), "")
            val der = Base64.getDecoder().decode(b64)
            cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        }.toList()
    }

    /**
     * Validates `certChainDer` (leaf DS certificate first) against `trustedIacaRoots`
     * using Java's PKIX CertPathValidator and returns the verified leaf P-256 public JWK JSON.
     */
    fun verifyAndExtractLeafP256Jwk(
        certChainDer: List<ByteArray>,
        trustedIacaRoots: List<X509Certificate>,
        enableRevocation: Boolean = false,
    ): String {
        if (certChainDer.isEmpty()) {
            throw SendException("Missing x5chain certificates in mdoc issuerAuth")
        }
        if (trustedIacaRoots.isEmpty()) {
            throw SendException("Trusted IACA root store must not be empty")
        }

        val cf = CertificateFactory.getInstance("X.509")
        val certs = certChainDer.map { der ->
            cf.generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        }
        val certPath = cf.generateCertPath(certs)
        val anchors = trustedIacaRoots.map { TrustAnchor(it, null) }.toSet()
        val pkixParams = PKIXParameters(anchors).apply {
            isRevocationEnabled = enableRevocation
        }
        try {
            CertPathValidator.getInstance("PKIX").validate(certPath, pkixParams)
        } catch (e: Exception) {
            throw SendException("x5chain PKIX validation failed: ${e.message}", e)
        }

        val leaf = certs.first()
        val ecKey = leaf.publicKey as? ECPublicKey
            ?: throw SendException("Leaf certificate public key is not EC")
        val x = bigIntToUnsigned32(ecKey.w.affineX)
        val y = bigIntToUnsigned32(ecKey.w.affineY)
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val jwk = buildJsonObject {
            put("kty", "EC")
            put("crv", "P-256")
            put("x", b64.encodeToString(x))
            put("y", b64.encodeToString(y))
        }
        return Json.encodeToString(jwk)
    }

    private fun bigIntToUnsigned32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size > 32 -> raw.copyOfRange(raw.size - 32, raw.size)
            else -> ByteArray(32).also { dst ->
                System.arraycopy(raw, 0, dst, 32 - raw.size, raw.size)
            }
        }
    }
}
