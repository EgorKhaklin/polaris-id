// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.x509.AuthorityKeyIdentifier
import org.bouncycastle.asn1.x509.Certificate
import org.multipaz.util.toBase64Url
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.PublicKey
import java.security.cert.CertPathValidator
import java.security.cert.CertPathValidatorException
import java.security.cert.CertPathValidatorException.BasicReason
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.security.cert.X509Extension
import java.time.Instant
import java.util.Base64
import java.util.Date

private const val MAX_BASE64_CHARS = (Bounds.X5C_DER_BYTES + 2) / 3 * 4

/** keyUsage, subjectAltName, basicConstraints and extendedKeyUsage: the extensions this profile reads. */
private val READ_EXTENSIONS = setOf("2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.37")
private const val KEY_CERT_SIGN = 5

/** Checks the verifier's certificate path and x509_hash. The caller verifies the request signature. */
class X509Trust(anchors: List<X509Certificate>) {
    companion object {
        /** H6: one to four DER certificates in the standard base64 alphabet, leaf first. */
        fun parse(x5c: List<String>): List<X509Certificate> {
            val factory = CertificateFactory.getInstance("X.509")
            val chain = if (x5c.size in 1..Bounds.X5C_CERTIFICATES) x5c.map { parse(it, factory) } else listOf(null)
            return chain.map {
                it ?: throw Refused("ro_x5c", "x5c is not 1 to ${Bounds.X5C_CERTIFICATES} DER certificates")
            }
        }

        private fun parse(entry: String, factory: CertificateFactory): X509Certificate? {
            if (entry.length > MAX_BASE64_CHARS) return null
            return try {
                val der = Base64.getDecoder().decode(entry)
                if (der.size > Bounds.X5C_DER_BYTES || Base64.getEncoder().encodeToString(der) != entry) return null
                val cert = factory.generateCertificate(der.inputStream()) as X509Certificate
                // The factory also reads PEM, BER and the first certificate of a longer input.
                if (!der.contentEquals(Certificate.getInstance(cert.encoded).getEncoded(ASN1Encoding.DER))) return null
                // Both are read again later, where nothing refuses a certificate over them.
                cert.subjectAlternativeNames
                authorityKeyId(cert)
                cert
            } catch (_: Exception) {
                null
            }
        }

        /** RFC 5280 section 4.2.1.1: the issuer's key identifier in [cert], as DCQL writes it. */
        fun authorityKeyId(cert: X509Certificate): String? {
            val extension = cert.getExtensionValue("2.5.29.35") ?: return null
            val value = ASN1OctetString.getInstance(extension).octets
            return AuthorityKeyIdentifier.getInstance(value).keyIdentifierOctets?.toBase64Url()
        }

        /** C4: the part of the client_id after `x509_hash:` is the hash of the leaf's DER. */
        fun checkHash(leaf: X509Certificate, clientIdAfterPrefix: String) {
            val digest = MessageDigest.getInstance("SHA-256").digest(leaf.encoded)
            if (clientIdAfterPrefix != Base64.getUrlEncoder().withoutPadding().encodeToString(digest)) {
                throw Refused("ci_hash", "client_id is not the hash of the certificate that signed the request")
            }
        }
    }

    private val roots = anchors.mapTo(mutableSetOf()) { TrustAnchor(it, null) }

    /** H7 to H10, at [atTime]. H9 runs first: a self-signed leaf is an anchor (H8) or has no path (H7). */
    fun check(chain: List<X509Certificate>, atTime: Instant) {
        val leaf = chain.first()
        if (selfSigned(leaf)) throw Refused("ro_leaf_self_signed", "the certificate that signed the request is self-signed")
        if (chain.any(::isAnchor)) throw Refused("ro_anchor_in_x5c", "x5c carries a trust anchor")
        checkPath(chain, atTime)
        val usage = leaf.keyUsage
        if (usage != null && usage.firstOrNull() != true) {
            throw Refused("ro_cert_validity", "the certificate that signed the request is not for signatures")
        }
    }

    private fun isAnchor(cert: X509Certificate) = roots.any {
        val anchor = it.trustedCert
        cert == anchor || (cert.subjectX500Principal == anchor.subjectX500Principal && spki(cert) == spki(anchor))
    }

    private fun spki(cert: X509Certificate) = Certificate.getInstance(cert.encoded).subjectPublicKeyInfo

    private fun selfSigned(leaf: X509Certificate): Boolean {
        if (leaf.issuerX500Principal != leaf.subjectX500Principal) return false
        return try {
            leaf.verify(leaf.publicKey)
            true
        } catch (_: GeneralSecurityException) {
            false
        }
    }

    private fun checkPath(chain: List<X509Certificate>, atTime: Instant) {
        val noPath = Refused("ro_chain", "x5c does not lead to a configured trust anchor")
        if (roots.isEmpty()) throw noPath
        // RFC 5280 section 4.2: a critical extension that is not processed refuses the certificate.
        // PKIX processes more extensions than this profile names, and lets a CA omit keyUsage.
        if (chain.any { !READ_EXTENSIONS.containsAll(it.criticalExtensionOIDs.orEmpty()) }) throw noPath
        if (chain.drop(1).any { it.keyUsage?.get(KEY_CERT_SIGN) != true }) throw noPath
        val factory = CertificateFactory.getInstance("X.509")
        try {
            val parameters = PKIXParameters(roots).apply {
                isRevocationEnabled = false
                date = Date.from(atTime)
            }
            val validator = CertPathValidator.getInstance("PKIX")
            try {
                validator.validate(factory.generateCertPath(chain), parameters)
            } catch (e: CertPathValidatorException) {
                if (e.reason != BasicReason.EXPIRED && e.reason != BasicReason.NOT_YET_VALID) throw e
                // PKIX can stop at validity before checking signatures. H7 takes precedence over H10.
                // This second pass can only select a refusal code, even for disjoint validity periods.
                validator.validate(factory.generateCertPath(chain.map(::DateDiagnosis)), parameters)
                throw Refused("ro_cert_validity", "a certificate in x5c is outside its validity period")
            }
        } catch (_: GeneralSecurityException) {
            throw noPath
        }
    }
}

/** Keeps the original signed bytes and all PKIX checks except the date failure already established. */
@Suppress("OVERRIDE_DEPRECATION")
private class DateDiagnosis(private val real: X509Certificate) : X509Certificate(), X509Extension by real {
    override fun checkValidity(date: Date) = Unit
    override fun checkValidity() = Unit
    override fun getEncoded() = real.encoded
    override fun getPublicKey() = real.publicKey
    override fun verify(key: PublicKey) = real.verify(key)
    override fun verify(key: PublicKey, provider: String?) = real.verify(key, provider)
    override fun getVersion() = real.version
    override fun getSerialNumber() = real.serialNumber
    override fun getIssuerDN() = real.issuerX500Principal
    override fun getSubjectDN() = real.subjectX500Principal
    override fun getNotBefore() = real.notBefore
    override fun getNotAfter() = real.notAfter
    override fun getTBSCertificate() = real.tbsCertificate
    override fun getSignature() = real.signature
    override fun getSigAlgName() = real.sigAlgName
    override fun getSigAlgOID() = real.sigAlgOID
    override fun getSigAlgParams() = real.sigAlgParams
    override fun getIssuerUniqueID() = real.issuerUniqueID
    override fun getSubjectUniqueID() = real.subjectUniqueID
    override fun getKeyUsage() = real.keyUsage
    override fun getBasicConstraints() = real.basicConstraints
    override fun toString() = real.toString()
}
