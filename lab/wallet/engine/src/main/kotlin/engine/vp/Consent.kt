// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1String
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x500.style.BCStyle
import java.security.cert.X509Certificate

/**
 * What the holder is shown: who asks, where the answer goes and everything that would leave. The
 * verifier's name comes from its certificate, never from its metadata. A page that signed nothing
 * has no name here, only the origin the platform gave.
 */
object Consent {
    fun view(request: VerifiedRequest, matches: List<Dcql.Match>): JsonObject = buildJsonObject {
        verifier(Verifier.of(request))
        put("credentials", buildJsonArray {
            for (match in matches) add(buildJsonObject {
                put("query", match.query.id)
                put("credential", match.credential.ref)
                put("others", JsonArray(match.others.map { JsonPrimitive(it.ref) }))
                put("format", match.credential.format)
                put("type", match.credential.type)
                put("asked", buildJsonArray {
                    for (claim in match.claims) add(buildJsonObject {
                        put("path", claim.query.path)
                        put("values", JsonArray(claim.selected.map { it.element }))
                        if (match.credential is HeldMdoc) put("intent_to_retain", claim.query.intentToRetain)
                    })
                })
                put("bundled", values(match.beside.bundled))
                put("always", values(match.beside.always))
                put("technical", JsonArray(match.beside.technical.map(::JsonPrimitive)))
            })
        })
    }

    private fun values(items: List<Located>) = buildJsonArray {
        for ((location, value) in items) add(buildJsonObject {
            put("path", JsonArray(location.map { if (it is Int) JsonPrimitive(it) else JsonPrimitive(it.toString()) }))
            put("value", value)
        })
    }

    /** The view of a refusal: who asked and where the answer would go. */
    fun refusal(verifier: Verifier): JsonObject = buildJsonObject { verifier(verifier) }

    /** The SHA-256 of the view's bytes as the engine emits them. */
    fun digest(view: JsonObject): String = sha256(view.toString())

    /** The certificate's dNSName subject alternative names. */
    fun dnsNames(leaf: X509Certificate): List<String> =
        leaf.subjectAlternativeNames.orEmpty().filter { it[0] == 2 }.map { it[1] as String }

    private fun JsonObjectBuilder.verifier(verifier: Verifier) {
        put("verifier", verifier.leaf?.let(::named) ?: JsonNull)
        if (verifier.origin != null) put("origin", verifier.origin) else put("response_host", verifier.responseHost)
    }

    private fun named(leaf: X509Certificate) = buildJsonObject {
        val subject = X500Name.getInstance(leaf.subjectX500Principal.encoded)
        put("organization", subject.first(BCStyle.O))
        put("common_name", subject.first(BCStyle.CN))
        put("dns_names", JsonArray(dnsNames(leaf).map(::JsonPrimitive)))
    }

    /** The first attribute of [type]. One part of a name can carry others beside it. */
    private fun X500Name.first(type: ASN1ObjectIdentifier): String? =
        (rdNs.flatMap { it.typesAndValues.asList() }.firstOrNull { it.type == type }?.value as? ASN1String)?.string
}
