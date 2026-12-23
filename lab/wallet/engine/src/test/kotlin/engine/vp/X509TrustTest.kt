// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CertificatePolicies
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.GeneralSubtree
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.NameConstraints
import org.bouncycastle.asn1.x509.PolicyInformation
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.jupiter.api.TestInstance
import org.multipaz.crypto.X509Cert
import org.multipaz.crypto.X509CertChain
import org.multipaz.crypto.X509CertChainValidationException
import java.security.KeyPair
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit.DAYS
import java.time.temporal.ChronoUnit.SECONDS
import java.util.Base64
import java.util.Date
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.toKotlinInstant

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class X509TrustTest {
    private val now = Instant.now().truncatedTo(SECONDS)

    private class Identity(commonName: String, val keys: KeyPair = ecKeys()) {
        val name = X500Name("CN=$commonName")
    }

    private val root = Identity("Root")
    private val issuer = Identity("Intermediate")
    private val verifier = Identity("Verifier")

    private fun issue(
        subject: Identity = verifier,
        signer: Identity = root,
        serial: Long = 3,
        ca: Boolean = false,
        start: Instant = now.minus(1, DAYS),
        end: Instant = now.plus(30, DAYS),
        usage: Int? = if (ca) KeyUsage.keyCertSign else KeyUsage.digitalSignature,
        padding: Int = 0,
        signingKey: PrivateKey = signer.keys.private,
        critical: Pair<ASN1ObjectIdentifier, ASN1Encodable>? = null,
    ): X509Certificate {
        val builder = JcaX509v3CertificateBuilder(
            signer.name, serial.toBigInteger(), Date.from(start), Date.from(end), subject.name, subject.keys.public,
        )
        val ids = JcaX509ExtensionUtils()
        builder.addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        builder.addExtension(Extension.subjectKeyIdentifier, false, ids.createSubjectKeyIdentifier(subject.keys.public))
        builder.addExtension(Extension.authorityKeyIdentifier, false, ids.createAuthorityKeyIdentifier(signer.keys.public))
        if (usage != null) builder.addExtension(Extension.keyUsage, true, KeyUsage(usage))
        if (!ca) {
            val dns = GeneralName(GeneralName.dNSName, "verifier.example")
            builder.addExtension(Extension.subjectAlternativeName, false, GeneralNames(dns))
        }
        if (padding > 0) {
            builder.addExtension(ASN1ObjectIdentifier("1.2.3.4"), false, DEROctetString(ByteArray(padding)))
        }
        if (critical != null) builder.addExtension(critical.first, true, critical.second)
        val signature = JcaContentSignerBuilder("SHA256withECDSA").build(signingKey)
        return JcaX509CertificateConverter().getCertificate(builder.build(signature))
    }

    private fun base64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)
    private fun digest(cert: X509Certificate) = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
    private fun hash(cert: X509Certificate) = Base64.getUrlEncoder().withoutPadding().encodeToString(digest(cert))
    private fun hasStandardSymbol(s: String) = '+' in s || '/' in s

    private val anchor = issue(root, serial = 1, ca = true)
    private val intermediate = issue(issuer, serial = 2, ca = true)
    private val leaf = generateSequence { issue() }.first {
        it.encoded.size % 3 != 0 && hasStandardSymbol(base64(digest(it))) && hasStandardSymbol(base64(it.encoded))
    }
    private val issued = issue(signer = issuer)
    private val selfSigned = Identity("Verifier").let { issue(it, it) }
    private val expired = issue(end = now.minusSeconds(1))
    private val future = issue(start = now.plus(1, DAYS))

    private data class Request(
        val x5c: List<String>,
        val id: String,
        val time: Instant,
        val anchors: List<X509Certificate>,
    ) {
        fun check(): X509Certificate {
            val chain = X509Trust.parse(x5c)
            X509Trust(anchors).check(chain, time)
            X509Trust.checkHash(chain.first(), id)
            return chain.first()
        }

        /** Whether Multipaz's own chain check takes [x5c]. It runs again on every request the engine trusts. */
        private fun multipaz(): Boolean = runBlocking {
            val chain = X509CertChain(x5c.map { X509Cert(ByteString(Base64.getDecoder().decode(it))) })
            try {
                chain.validate(validateAt = time.toKotlinInstant())
                true
            } catch (_: X509CertChainValidationException) {
                false
            }
        }

        fun trusted(expected: X509Certificate) {
            assertEquals(expected, check())
            assertTrue(multipaz())
        }

        fun refused(code: String) = assertEquals(code, assertFailsWith<Refused> { check() }.code)

        /** Refused here because the later check would refuse it. */
        fun refusedByBoth(code: String) {
            refused(code)
            assertFalse(multipaz())
        }
    }

    private fun request(first: X509Certificate, vararg rest: X509Certificate) =
        Request((listOf(first) + rest).map { base64(it.encoded) }, hash(first), now, listOf(anchor))

    private val direct = request(leaf)
    private val via = request(issued, intermediate)
    private val twoAnchors = listOf(selfSigned, anchor)

    // Twin viaIntermediate. Mutant requires at least two entries.
    @Test fun directLeaf() = direct.trusted(leaf)

    // Twin directLeaf. Mutant allows only one entry.
    @Test fun viaIntermediate() = via.trusted(issued)

    // Twin directLeaf. Mutant reports ro_chain for an out-of-range count.
    @Test fun emptyHeader() = direct.copy(x5c = emptyList()).refused("ro_x5c")

    private val levels = listOf(issuer, Identity("Second"), Identity("Third"), Identity("Fourth"))

    private fun pathOfSize(size: Int): Request {
        val path = levels.take(size - 1) + root
        val certificates = path.zipWithNext { child, parent -> issue(child, parent, ca = true) }
        return request(issued, *certificates.toTypedArray())
    }

    // Twin viaIntermediate. Mutant lowers the entry limit to three.
    @Test fun fourEntries() = pathOfSize(4).trusted(issued)

    // Twin fourEntries. Mutant raises the entry limit to five.
    @Test fun fiveEntries() = pathOfSize(5).refused("ro_x5c")

    // Twin directLeaf. Mutant translates the URL alphabet before decoding.
    @Test fun urlAlphabet() {
        val url = Base64.getUrlEncoder().encodeToString(leaf.encoded)
        direct.copy(x5c = listOf(url)).refused("ro_x5c")
    }

    // Twin directLeaf. Mutant skips canonical base64 re-encoding.
    @Test fun missingPadding() {
        direct.copy(x5c = listOf(direct.x5c.single().trimEnd('='))).refused("ro_x5c")
    }

    // Twin viaIntermediate. Mutant drops the comparison with the complete DER input.
    @Test fun trailingByte() {
        via.copy(x5c = listOf(via.x5c.first(), base64(intermediate.encoded + 0))).refused("ro_x5c")
    }

    // ECDSA signatures vary in length. Adjust a noncritical extension to hit the exact boundary.
    private fun leafOfSize(bytes: Int): X509Certificate {
        var padding = bytes - leaf.encoded.size
        repeat(100) {
            val cert = issue(padding = padding)
            if (cert.encoded.size == bytes) return cert
            padding += bytes - cert.encoded.size
        }
        error("Could not issue a $bytes byte certificate")
    }

    // Twin directLeaf. Mutant lowers the DER limit to 8191.
    @Test fun eightKiB() {
        val large = leafOfSize(8192)
        request(large).trusted(large)
    }

    // Twin eightKiB. Mutant raises the DER limit to 8193.
    @Test fun overEightKiB() = request(leafOfSize(8193)).refused("ro_x5c")

    // Twin directLeaf. Mutant accepts the configured anchor at the end of x5c.
    @Test fun appendedAnchor() = request(leaf, anchor).refused("ro_anchor_in_x5c")

    // Twin directLeaf. Mutant compares anchors by DER alone.
    @Test fun reissuedAnchor() {
        val reissued = issue(root, serial = 4, ca = true)
        request(leaf, reissued).refused("ro_anchor_in_x5c")
    }

    // Twin directLeaf. Mutant configures only the first trust anchor.
    @Test fun secondAnchor() = direct.copy(anchors = twoAnchors).trusted(leaf)

    // Twin secondAnchor. Mutant M-selfsigned removes H9. H9 precedes H8, which this leaf also fails.
    @Test fun configuredSelfSignedLeaf() {
        request(selfSigned).copy(anchors = twoAnchors).refused("ro_leaf_self_signed")
    }

    // Twin directLeaf. Mutant M-selfsigned removes H9. H9 precedes H7, which this leaf also fails.
    @Test fun untrustedSelfSignedLeaf() = request(selfSigned).refused("ro_leaf_self_signed")

    // Twin directLeaf. Mutant treats equal issuer and subject names as proof of a self-signature.
    @Test fun sameNameDifferentKey() {
        val sameName = issue(subject = Identity("Root"))
        request(sameName).trusted(sameName)
    }

    // Twin directLeaf. Mutant skips PKIX validation.
    @Test fun unconfiguredCa() {
        val other = Identity("Other root")
        val otherAnchor = issue(other, other, serial = 5, ca = true)
        direct.copy(anchors = listOf(otherAnchor)).refused("ro_chain")
    }

    // Twin viaIntermediate. Mutant skips PKIX validation.
    @Test fun missingIntermediate() = via.copy(x5c = via.x5c.take(1)).refused("ro_chain")

    // Twin directLeaf. Mutant lets a date outside the validity period pass.
    @Test fun expiredLeaf() = request(expired).refused("ro_cert_validity")

    // Twin futureWindow. Mutant lets a date outside the validity period pass.
    @Test fun futureLeaf() = request(future).refused("ro_cert_validity")

    // Twin viaIntermediate. Mutant lets a date outside the validity period pass.
    @Test fun expiredIntermediate() {
        val old = issue(issuer, serial = 2, ca = true, end = now.minusSeconds(1))
        request(issued, old).refused("ro_cert_validity")
    }

    // Twin directLeaf. Mutant uses Date() for the PKIX date.
    @Test fun futureWindow() = request(future).copy(time = now.plus(2, DAYS)).trusted(future)

    // Twin directLeaf. Mutant drops the digitalSignature check.
    @Test fun wrongUsage() = request(issue(usage = KeyUsage.keyAgreement)).refused("ro_cert_validity")

    // Twin directLeaf. Mutant requires a keyUsage extension.
    @Test fun absentUsage() {
        val unrestricted = issue(usage = null)
        request(unrestricted).trusted(unrestricted)
    }

    // Twin viaIntermediate. Mutant drops the keyCertSign check.
    @Test fun intermediateWithoutUsage() {
        request(issued, issue(issuer, serial = 2, ca = true, usage = null)).refusedByBoth("ro_chain")
        request(issued, issue(issuer, serial = 2, ca = true, usage = KeyUsage.cRLSign)).refusedByBoth("ro_chain")
    }

    // Twin viaIntermediate. Mutant drops the check on critical extensions. The constraint is met.
    @Test fun criticalNameConstraints() {
        val permitted = GeneralSubtree(GeneralName(GeneralName.dNSName, "verifier.example"))
        val constraints = Extension.nameConstraints to NameConstraints(arrayOf(permitted), null)
        request(issued, issue(issuer, serial = 2, ca = true, critical = constraints)).refusedByBoth("ro_chain")
    }

    // Twin directLeaf. Mutant checks critical extensions above the leaf only.
    @Test fun criticalPolicies() {
        val policies = CertificatePolicies(PolicyInformation(ASN1ObjectIdentifier("2.5.29.32.0")))
        request(issue(critical = Extension.certificatePolicies to policies)).refusedByBoth("ro_chain")
    }

    // Twin directLeaf. Mutant refuses every critical extension but keyUsage.
    @Test fun criticalExtendedUsage() {
        val usage = Extension.extendedKeyUsage to ExtendedKeyUsage(KeyPurposeId.id_kp_clientAuth)
        val cert = issue(critical = usage)
        request(cert).trusted(cert)
    }

    // Twin directLeaf. Mutant looks for an anchor at the end of x5c alone.
    @Test fun anchorInTheMiddle() {
        val other = Identity("Other root")
        val otherCa = issue(other, other, serial = 5, ca = true)
        request(issue(signer = other), anchor, otherCa).refused("ro_anchor_in_x5c")
    }

    // Twin appendedAnchor. Mutant compares anchors by key alone.
    @Test fun anchorKeyUnderAnotherName() {
        val renamed = Identity("Renamed", root.keys)
        request(leaf, issue(renamed, renamed, serial = 6, ca = true)).refused("ro_chain")
    }

    // Twin viaIntermediate. Mutant does not compare. The gate passes the leaf: row ci-hash-of-issuer-cert.
    @Test fun intermediateHash() = via.copy(id = hash(intermediate)).refused("ci_hash")

    // Twin directLeaf. Mutant accepts a hex digest.
    @Test fun hexHash() = direct.copy(id = HexFormat.of().formatHex(digest(leaf))).refused("ci_hash")

    // Twin directLeaf. Mutant strips padding before comparison.
    @Test fun paddedHash() = direct.copy(id = direct.id + "=").refused("ci_hash")

    // Twin directLeaf. Mutant accepts the standard alphabet. Only the alphabet changes.
    @Test fun standardHash() = direct.copy(id = base64(digest(leaf)).trimEnd('=')).refused("ci_hash")

    // Twin directLeaf. Mutant removes H6's DER comparison. H6 precedes H8.
    @Test fun trailingByteAfterAnchor() {
        val bad = direct.x5c + base64(anchor.encoded) + base64(leaf.encoded + 0)
        direct.copy(x5c = bad).refused("ro_x5c")
    }

    // Twin directLeaf. Mutant classifies every PKIX date error as H10. H7 precedes H10.
    @Test fun expiredWithBadSignature() {
        request(issue(end = now.minusSeconds(1), signingKey = issuer.keys.private)).refused("ro_chain")
    }

    // Twin directLeaf. Mutant lets a date outside the validity period pass. H10 precedes C4.
    @Test fun expiredWithWrongHash() = request(expired).copy(id = direct.id).refused("ro_cert_validity")
}
