// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import kotlin.math.abs

/**
 * Reads the finished answer as a verifier would and holds it to what the holder agreed to. It
 * works from the bytes alone, with readers of its own: it calls neither the code that chose the
 * claims nor the code that built the answer. Any difference ends the session, and nothing is sent.
 */
class Inspector(private val consented: Consented, private val clock: () -> Instant) {
    /** Refuses [envelope], the text that will be encrypted, unless it tells exactly what the view told. */
    suspend fun check(envelope: String) {
        val answers = rule("inspector_envelope", "the answer is not vp_token and the request's state") {
            val members = objectOf(envelope)
            require(members.keys == setOfNotNull("vp_token", "state".takeIf { consented.state != null }))
            require(consented.state == null || members["state"] == JsonPrimitive(consented.state))
            members.getValue("vp_token") as JsonObject
        }
        val texts = rule("inspector_queries", "the answer does not give each query its one presentation") {
            require(answers.keys == consented.shares.map { it.query }.toSet())
            answers.mapValues { (_, presentations) -> string((presentations as JsonArray).single()) }
        }
        for (share in consented.shares) {
            val text = texts.getValue(share.query)
            if (share.format == "mso_mdoc") mdoc(share, text) else sdJwt(share, text)
        }
    }

    // ------------------------------------------------------------------ what was shown

    /** Something the bytes tell. [name] is what a view may call it by when it does not give the value. */
    private class Seen(val place: List<Any>, val value: JsonElement?, val name: String?)

    /** Every value the view gave is there once, and whatever else is there the view named. */
    private fun compare(share: Share, seen: List<Seen>) = rule("inspector_claims", "the answer tells other than the view did") {
        val rest = seen.toMutableList()
        for (shown in share.told) {
            val at = rest.indexOfFirst { it.place == shown.location && it.value == shown.element }
            require(at >= 0)
            rest.removeAt(at)
        }
        require(rest.map { requireNotNull(it.name) }.toSet() == share.technical)
    }

    private fun compareBytes(share: Share, issuerPart: ByteArray, pieces: List<Pair<String?, ByteArray>>) =
        rule("inspector_list", "the answer carries other bytes of the credential than were agreed") {
            require(issuerPart.contentEquals(share.issuerPart) && pieces.size == share.pieces.size)
            for ((piece, agreed) in pieces zip share.pieces) {
                require(piece.first == agreed.namespace && piece.second.contentEquals(agreed.bytes))
            }
        }

    // ------------------------------------------------------------------ SD-JWT VC, RFC 9901

    private suspend fun sdJwt(share: Share, text: String) {
        val refusal = "the SD-JWT is not bound to this request"
        val parts = text.split('~')
        rule("inspector_sd_jwt", refusal) { require(parts.size >= 2) }
        val (jwt, binding) = parts.first() to parts.last()
        val disclosures = parts.subList(1, parts.size - 1)
        compareBytes(share, jwt.encodeToByteArray(), disclosures.map { null to it.encodeToByteArray() })
        val (payload, seen) = rule("inspector_sd_jwt", "the SD-JWT cannot be read as RFC 9901 has it") {
            val (header, body) = jwt.split('.').also { require(it.size == 3) }.take(2).map { objectOf(issued(it)) }
            body to headerSeen(header) + SdJwtReader(disclosures).read(body)
        }
        compare(share, seen)
        rule("inspector_sd_jwt", refusal) {
            val (header, body, signature) = binding.split('.').also { require(it.size == 3) }
            val claims = objectOf(text(unpad(body)))
            require(objectOf(text(unpad(header))) == JsonObject(mapOf("typ" to JsonPrimitive("kb+jwt"), "alg" to share.holderAlg)))
            require(claims.keys == setOf("iat", "aud", "nonce", "sd_hash"))
            val audience = when (val to = consented.to) {
                is Destination.Address -> to.clientId
                is Destination.Page -> "origin:" + to.origin
            }
            require(string(claims["aud"]) == audience && string(claims["nonce"]) == consented.nonce)
            require(unpad(string(claims["sd_hash"])).contentEquals(digest("SHA-256", text.removeSuffix(binding).encodeToByteArray())))
            val iat = (claims["iat"] as JsonPrimitive).also { require(!it.isString) }.content.toLong()
            require(abs(clock().epochSecond - iat) <= CLOCK_SECONDS)
            val key = EcPublicKey.fromJwk((payload["cnf"] as JsonObject)["jwk"] as JsonObject)
            verify(key, "$header.$body".encodeToByteArray(), unpad(signature))
        }
    }

    /** RFC 7519 section 5.3 lets a header repeat a claim, so a name of either list may stand there. */
    private fun headerSeen(header: JsonObject) = header.flatMap { (name, value) ->
        if (name in JWT_HEADER) listOf(Seen(listOf(name), null, name)) else open(listOf(name), value, name.takeIf { it in CREDENTIAL_CLAIMS })
    }

    private fun open(place: List<Any>, value: JsonElement, name: String?): List<Seen> {
        val inside = when (value) {
            is JsonObject -> value.map { (member, item) -> open(place + member, item, name) }
            is JsonArray -> value.mapIndexed { index, item -> open(place + index, item, name) }
            else -> emptyList()
        }
        return if (inside.isEmpty()) listOf(Seen(place, value, name)) else inside.flatten()
    }

    /** What the claims tell with these disclosures and no others, each at its place in what the issuer signed. */
    private class SdJwtReader(raws: List<String>) {
        private val unread = raws.associateBy { encoder.encodeToString(digest("SHA-256", it.encodeToByteArray())) }.toMutableMap()

        fun read(payload: JsonObject): List<Seen> {
            val seen = objectAt(emptyList(), JsonObject(payload - "_sd_alg"), null)
            // A disclosure no digest stands for tells whoever looks at it something the issuer never signed.
            require(unread.isEmpty())
            return seen
        }

        private fun valueAt(place: List<Any>, value: JsonElement, name: String?): List<Seen> = when (value) {
            is JsonObject -> objectAt(place, value, name)
            is JsonArray -> arrayAt(place, value, name)
            else -> listOf(Seen(place, value, name))
        }

        private fun objectAt(place: List<Any>, value: JsonObject, name: String?): List<Seen> {
            val members = value.entries.filter { it.key != "_sd" }.map { it.key to it.value } +
                (value["_sd"] as JsonArray?).orEmpty().mapNotNull { disclosed(it)?.let { parts -> string(parts[1]) to parts[2] } }
            if (members.isEmpty()) return listOf(Seen(place, JsonObject(emptyMap()), name))
            return members.flatMap { (member, item) ->
                valueAt(place + member, item, if (place.isEmpty()) member.takeIf { it in CREDENTIAL_CLAIMS } else name)
            }
        }

        private fun arrayAt(place: List<Any>, value: JsonArray, name: String?): List<Seen> {
            val seen = value.flatMapIndexed { index, item ->
                val digest = (item as? JsonObject)?.takeIf { it.keys == setOf("...") }?.get("...")
                val shown = if (digest == null) item else disclosed(digest)?.get(1)
                if (shown == null) emptyList() else valueAt(place + index, shown, name)
            }
            return seen.ifEmpty { listOf(Seen(place, JsonArray(emptyList()), name)) }
        }

        private fun disclosed(digest: JsonElement) = unread.remove(string(digest))?.let { parse(issued(it)) as JsonArray }
    }

    // ------------------------------------------------------------------ mdoc, ISO/IEC 18013-5

    private suspend fun mdoc(share: Share, text: String) {
        val refusal = "the DeviceResponse is not one signed document for this request"
        val (issuerAuth, items, deviceSignature) = rule("inspector_mdoc", refusal) {
            val response = members(unpad(text), "version", "documents", "status")
            require(StrictCbor.parse(response.getValue("version")) == Tstr("1.0") && StrictCbor.parse(response.getValue("status")) == Uint(0UL))
            val document = members(StrictCbor.inside(response.getValue("documents")).single(), "docType", "issuerSigned", "deviceSigned")
            require(StrictCbor.parse(document.getValue("docType")) == Tstr(share.type))
            val signed = members(document.getValue("issuerSigned"))
            require(signed.keys - "nameSpaces" == setOf("issuerAuth"))
            val namespaces = signed["nameSpaces"]?.let { members(it) }.orEmpty().mapValues { StrictCbor.inside(it.value) }
            // An empty list still tells the name it stands under.
            require(namespaces.values.none { it.isEmpty() } && ("nameSpaces" !in signed || namespaces.isNotEmpty()))
            val device = members(document.getValue("deviceSigned"), "nameSpaces", "deviceAuth")
            require(device.getValue("nameSpaces").contentEquals(NO_DEVICE_NAMES))
            val signature = members(device.getValue("deviceAuth"), "deviceSignature").getValue("deviceSignature")
            Triple(
                signed.getValue("issuerAuth"), namespaces.flatMap { (namespace, list) -> list.map { namespace to it } },
                StrictCbor.inside(signature).map(StrictCbor::parse),
            )
        }
        compareBytes(share, issuerAuth, items)
        val (security, seen) = rule("inspector_mdoc", "the DeviceResponse carries an item its issuer did not sign") {
            val (protected, unprotected, payload) = StrictCbor.parse(issuerAuth).asArray
            val security = wrapped(StrictCbor.parse(payload.asBstr))
            val algorithm = security["digestAlgorithm"].asTstr
            val told = items.map { (namespace, bytes) ->
                val item = wrapped(StrictCbor.parse(bytes))
                val signed = security["valueDigests"][namespace].asMap.getValue(item["digestID"]).asBstr
                require(signed.contentEquals(digest(algorithm, bytes)))
                Seen(listOf(namespace, item["elementIdentifier"].asTstr), item["elementValue"].toJson(), null)
            }
            security to told + securitySeen(security) + listOf(StrictCbor.parse(protected.asBstr), unprotected).flatMap(::labelsSeen)
        }
        compare(share, seen)
        rule("inspector_mdoc", refusal) {
            val (protected, unprotected, payload, signature) = deviceSignature.also { require(it.size == 4) }
            require(protected.asBstr.contentEquals(Cbor.encode(buildCborMap { put(1L, share.holderAlg.content.toLong()) })))
            require(unprotected.asMap.isEmpty() && payload == Simple.NULL)
            val key = EcPublicKey.fromDataItem(security["deviceKeyInfo"]["deviceKey"])
            verify(key, deviceInput(protected.asBstr, share.type), signature.asBstr)
        }
    }

    private fun securitySeen(security: DataItem): List<Seen> = security.asMap.flatMap { (key, value) ->
        val name = key.asTstr
        val known = SECURITY_OBJECT[name] ?: return@flatMap listOf(Seen(listOf(name), value.toJson(), null))
        val more = if (known.isEmpty()) emptyMap() else value.asMap.filterKeys { it.asTstr !in known }
        more.map { (inner, item) -> Seen(listOf(name, inner.asTstr), item.toJson(), null) } + Seen(listOf(name), null, name)
    }

    private fun labelsSeen(header: DataItem): List<Seen> = header.asMap.map { (label, value) ->
        val name = if (label is Tstr) null else COSE_HEADER[label.asNumber]
        if (name != null) Seen(listOf(name), null, name)
        else Seen(listOf(if (label is Tstr) label.value else label.asNumber.toString()), value.toJson(), null)
    }

    /** RFC 9052 section 4.4 over the DeviceAuthentication of OpenID4VP 1.0 Appendix B.2.6.1, or B.2.6.2 for a page. */
    private fun deviceInput(protected: ByteArray, type: String): ByteArray {
        val (crv, kty, x, y) = listOf("crv", "kty", "x", "y").map { string(consented.responseKey.jwk[it]) }
        val thumbprint = digest("SHA-256", """{"crv":"$crv","kty":"$kty","x":"$x","y":"$y"}""".encodeToByteArray())
        val (handover, info) = when (val to = consented.to) {
            is Destination.Address -> "OpenID4VPHandover" to buildCborArray {
                add(to.clientId)
                add(consented.nonce)
                add(thumbprint)
                add(to.responseUri)
            }
            is Destination.Page -> "OpenID4VPDCAPIHandover" to buildCborArray {
                add(to.origin)
                add(consented.nonce)
                add(thumbprint)
            }
        }
        val authentication = Cbor.encode(buildCborArray {
            add("DeviceAuthentication")
            add(buildCborArray {
                add(Simple.NULL)
                add(Simple.NULL)
                add(buildCborArray {
                    add(handover)
                    add(digest("SHA-256", Cbor.encode(info)))
                })
            })
            add(type)
            add(Tagged(Tagged.ENCODED_CBOR, Bstr(byteArrayOf(0xa0.toByte()))))
        })
        return Cbor.encode(buildCborArray {
            add("Signature1")
            add(protected)
            add(ByteArray(0))
            add(Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(authentication))))
        })
    }

    companion object {
        /** Refuses [jwe] unless it is sealed to [key] and under its enc, and says nothing else in the clear. */
        fun checkSealed(jwe: String, key: ResponseKey.Chosen) = rule("inspector_jwe", "the answer is not sealed as agreed") {
            require(jwe.length <= MAX_JWE_CHARS)
            val parts = jwe.split('.')
            require(parts.size == 5 && parts[1].isEmpty() && parts.drop(2).all { it.isNotEmpty() })
            val header = objectOf(text(unpad(parts[0])))
            require(header.keys == setOf("alg", "enc", "kid", "epk"))
            require(string(header["alg"]) == "ECDH-ES" && string(header["enc"]) == key.enc)
            require(string(header["kid"]) == string(key.jwk["kid"]))
            val epk = header["epk"] as JsonObject
            require(epk.keys == setOf("kty", "crv", "x", "y") && string(epk["kty"]) == "EC" && string(epk["crv"]) == "P-256")
        }

        private const val MAX_JWE_CHARS = 1024 * 1024
        private const val CLOCK_SECONDS = 60L

        /** Tag 24 around the empty map: the device adds nothing of its own. */
        private val NO_DEVICE_NAMES = byteArrayOf(0xd8.toByte(), 0x18, 0x41, 0xa0.toByte())

        /** What a view may name without its value: claims about the credential (draft-ietf-oauth-sd-jwt-vc-28, RFC 7519). */
        private val CREDENTIAL_CLAIMS = setOf("vct", "vct#integrity", "cnf", "status", "iss", "iat", "nbf", "exp")

        /** RFC 7515 section 4.1. */
        private val JWT_HEADER = setOf("typ", "cty", "alg", "crit", "kid", "jwk", "jku", "x5c", "x5t", "x5t#S256", "x5u")

        /** The mobile security object. Where a member has names of its own, any other name in it gives its value. */
        private val SECURITY_OBJECT = mapOf(
            "version" to emptySet(), "docType" to emptySet(), "digestAlgorithm" to emptySet(), "valueDigests" to emptySet(),
            "status" to emptySet(), "deviceKeyInfo" to setOf("deviceKey", "keyAuthorizations"),
            "validityInfo" to setOf("signed", "validFrom", "validUntil", "expectedUpdate"),
        )

        /** RFC 9052 section 3.1, RFC 9360 section 2 and RFC 9596 section 2. */
        private val COSE_HEADER = mapOf(
            1L to "alg", 2L to "crit", 3L to "content type", 4L to "kid", 5L to "IV", 6L to "Partial IV",
            16L to "typ", 32L to "x5bag", 33L to "x5chain", 34L to "x5t", 35L to "x5u",
        )

        private val encoder: Base64.Encoder = Base64.getUrlEncoder().withoutPadding()

        /** Whatever goes wrong while a rule reads is a refusal by that rule. */
        private inline fun <T> rule(code: String, message: String, read: () -> T): T = try {
            read()
        } catch (_: Exception) {
            throw Refused(code, message)
        }

        private fun digest(algorithm: String, bytes: ByteArray): ByteArray = MessageDigest.getInstance(algorithm).digest(bytes)

        private fun string(value: JsonElement?): String = (value as JsonPrimitive).also { require(it.isString) }.content

        private fun parse(text: String): JsonElement = StrictJson.parse(text, Int.MAX_VALUE)

        private fun objectOf(text: String) = parse(text) as JsonObject

        private fun text(bytes: ByteArray) = bytes.decodeToString(throwOnInvalidSequence = true)

        /** A part the issuer wrote, however it spelled it: its bytes are held to the record's already. */
        private fun issued(part: String) = text(Base64.getUrlDecoder().decode(part))

        /** Base64url in its one spelling: no padding, no stray bits. */
        private fun unpad(text: String): ByteArray =
            Base64.getUrlDecoder().decode(text).also { require(encoder.encodeToString(it) == text) }

        /** The members of a CBOR map as written; with [names], exactly those. */
        private fun members(bytes: ByteArray, vararg names: String): Map<String, ByteArray> {
            require(StrictCbor.parse(bytes) is CborMap)
            val members = StrictCbor.inside(bytes).chunked(2).associate { (name, value) -> StrictCbor.parse(name).asTstr to value }
            require(names.isEmpty() || members.keys == names.toSet())
            return members
        }

        private fun wrapped(item: DataItem): DataItem {
            require(item is Tagged && item.tagNumber == Tagged.ENCODED_CBOR)
            return StrictCbor.parse(item.taggedItem.asBstr)
        }

        private suspend fun verify(key: EcPublicKey, signed: ByteArray, signature: ByteArray) {
            require(signature.size == 64)
            Crypto.checkSignature(key, signed, Algorithm.ESP256, EcSignature.fromCoseEncoded(signature))
        }
    }
}
