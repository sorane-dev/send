package dev.sorane.send

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import uniffi.send_crypto_ffi.verifyX5chainP256Jwk
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.util.Base64

/**
 * Verifier-side PKIX validator for ISO 18013-5 `x5chain` certificates against trusted IACA roots.
 */
object X5ChainVerifier {
    // DER AlgorithmIdentifier: SEQUENCE { OID 1.2.840.10045.2.1 (id-ecPublicKey), OID 1.2.840.10045.3.1.7 (secp256r1) }
    private val P256_ALGO_ID_DER = byteArrayOf(
        0x30, 0x13,
        0x06, 0x07, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x02, 0x01,
        0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x03, 0x01, 0x07,
    )
    private val SECP256R1_ORDER = BigInteger(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        16,
    )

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
     * Validates `certChainDer` against PEM-encoded trusted IACA roots via Rust `send_crypto::x509`
     * PKIX + strict P-256 (`1.2.840.10045.3.1.7`) curve validation.
     */
    fun verifyAndExtractLeafP256Jwk(
        certChainDer: List<ByteArray>,
        trustedIacaPems: List<String>,
        nowUnixSec: Long = Instant.now().epochSecond,
    ): String = verifyX5chainP256Jwk(
        x5chainDer = certChainDer,
        trustedIacaPems = trustedIacaPems,
        nowUnixSec = nowUnixSec.toULong(),
    )

    /**
     * Validates `certChainDer` (leaf DS certificate first) against `trustedIacaRoots`
     * using Java's PKIX CertPathValidator, verifies the leaf key uses NIST P-256
     * (OID `1.2.840.10045.3.1.7`), and returns the verified leaf P-256 public JWK JSON.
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
        val spkiDer = ecKey.encoded
            ?: throw SendException("Leaf EC public key missing DER SPKI encoding")
        if (!hasP256AlgorithmIdentifier(spkiDer)
            || ecKey.params.curve.field.fieldSize != 256
            || ecKey.params.order != SECP256R1_ORDER
        ) {
            throw SendException("Leaf certificate public key curve is not P-256 (OID 1.2.840.10045.3.1.7)")
        }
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

    internal fun hasP256AlgorithmIdentifier(spkiDer: ByteArray): Boolean {
        val needle = P256_ALGO_ID_DER
        if (spkiDer.size < needle.size + 1) return false
        outer@ for (i in 0..(spkiDer.size - needle.size - 1)) {
            for (j in needle.indices) {
                if (spkiDer[i + j] != needle[j]) continue@outer
            }
            if (spkiDer[i + needle.size] == 0x03.toByte()) {
                return true
            }
        }
        return false
    }

    private fun bigIntToUnsigned32(value: BigInteger): ByteArray {
        if (value.signum() < 0) {
            throw SendException("EC coordinate must be non-negative")
        }
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> ByteArray(32).also { dst ->
                System.arraycopy(raw, 0, dst, 32 - raw.size, raw.size)
            }
            else -> throw SendException("EC coordinate exceeds 32 bytes (not P-256)")
        }
    }
}
