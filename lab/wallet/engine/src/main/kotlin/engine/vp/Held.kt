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
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborDouble
import org.multipaz.cbor.CborFloat
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.MajorType
import org.multipaz.cbor.Nint
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.Uint
import org.multipaz.cose.Cose
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.EcPublicKey
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.util.fromBase64Url
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * One thing a credential discloses on its own: a disclosure of an SD-JWT, or an element of an
 * mdoc. [raw] is the disclosure as the issuer wrote it, null for an mdoc element.
 */
data class Leaf(val location: List<Any>, val raw: String?)

/** A disclosure of an SD-JWT, or an element of an mdoc with its [namespace], in the issuer's own bytes. */
class Piece(val namespace: String?, val bytes: ByteArray)

/**
 * What a presentation tells the verifier beside the claims it asked for. [bundled] shares a
 * disclosure with one of them, [always] is readable in every presentation of the credential, and
 * [technical] names the members about the credential itself. The rest is about the person.
 */
data class Beside(val bundled: List<Located>, val always: List<Located>, val technical: List<String>)

private fun List<Any>.startsWith(other: List<Any>) = size >= other.size && subList(0, other.size) == other

/** A credential the wallet holds, as the queries read it. */
sealed class Held(val ref: String, val format: String, val type: String, val chain: List<X509Certificate>) {
    /** The issuer signature's `alg`, and the member of a verifier's metadata that would list it. */
    abstract val issuerAlg: JsonPrimitive
    abstract val issuerAlgList: String

    /** What this credential's holder key can sign as, the default first, and the member that would list it. */
    abstract val holderAlgs: List<JsonPrimitive>
    abstract val holderAlgList: String
    abstract val holderAlgRefusal: Refused

    /** The path of each claim a query can name, without its value. What an array holds is not told apart. */
    abstract val names: List<List<String>>

    /** What [path] selects, or null where that is a processing error. */
    abstract fun select(path: JsonArray): List<Located>?

    /** Every leaf that showing [locations] discloses. */
    abstract fun leaves(locations: List<List<Any>>): List<Leaf>

    /** What a presentation showing [locations] tells beside them. */
    abstract fun beside(locations: List<List<Any>>): Beside

    /** What every presentation carries: the issuer's signature and what it signs, in the issuer's own bytes. */
    abstract val issuerPart: ByteArray

    /** What showing [locations] adds to that, in the issuer's order. */
    abstract fun pieces(locations: List<List<Any>>): List<Piece>

    /**
     * Every value a presentation showing [locations] tells, those the view shows by name only left out.
     * Each stands at its place as the issuer signed it: in an array, withheld entries count.
     */
    abstract fun told(locations: List<List<Any>>): List<Located>
}

/** An SD-JWT VC with every disclosure the issuer gave (RFC 9901). */
class HeldSdJwt private constructor(
    ref: String,
    type: String,
    chain: List<X509Certificate>,
    override val issuerAlg: JsonPrimitive,
    private val header: JsonObject,
    private val opened: Opened,
    private val parts: List<String>,
) : Held(ref, Dcql.SD_JWT, type, chain) {
    private val claims get() = opened.claims
    private val disclosures get() = opened.disclosures

    override val issuerAlgList get() = "sd-jwt_alg_values"
    override val holderAlgs get() = listOf(JsonPrimitive("ES256"))
    override val holderAlgList get() = "kb-jwt_alg_values"
    override val holderAlgRefusal
        get() = Refused("kb_alg_unsupported", "the verifier's kb-jwt_alg_values does not list ES256")
    override val names get() = names(claims, emptyList())

    private fun names(at: JsonObject, path: List<String>): List<List<String>> = at.flatMap { (name, value) ->
        if (value is JsonObject && value.isNotEmpty()) names(value, path + name) else listOf(path + name)
    }

    override fun select(path: JsonArray) = try {
        ClaimsPath.locate(claims, path)
    } catch (_: ClaimsPath.PathException) {
        null
    }

    /** Every disclosure on the way down to a location, and every one inside what it selects. */
    override fun leaves(locations: List<List<Any>>) = disclosures.filter { leaf ->
        locations.any { it.startsWith(leaf.location) || leaf.location.startsWith(it) }
    }

    override fun beside(locations: List<List<Any>>): Beside {
        val (bundled, always, technical) = claimsBeside(locations)
        return Beside(bundled, always + headerBeside.always, (technical + headerBeside.technical).distinct())
    }

    private fun claimsBeside(locations: List<List<Any>>): Beside {
        val sent = leaves(locations)
        val withheld = (disclosures - sent.toSet()).mapTo(mutableSetOf()) { it.location }
        val rest = readable(Located(emptyList(), claims), withheld).filter { item -> locations.none { item.location.startsWith(it) } }
        val (bundled, plain) = rest.partition { item -> sent.any { item.location.startsWith(it.location) } }
        val (technical, always) = plain.partition { it.location.first() in TECHNICAL }
        return Beside(bundled, always, technical.map { it.location.first().toString() })
    }

    private val headerBeside: Beside by lazy {
        val (signature, more) = header.entries.partition { it.key in HEADER }
        val open = more.flatMap { (name, value) -> readable(Located(listOf(name), value), emptySet()) }
        val (technical, always) = open.partition { it.location.first() in TECHNICAL }
        Beside(emptyList(), always, technical.map { it.location.first().toString() } + signature.map { it.key })
    }

    override val issuerPart get() = parts.first().encodeToByteArray()

    override fun pieces(locations: List<List<Any>>): List<Piece> {
        val sent = leaves(locations).mapTo(mutableSetOf()) { it.raw }
        return parts.drop(1).filter { it in sent }.map { Piece(null, it.encodeToByteArray()) }
    }

    override fun told(locations: List<List<Any>>): List<Located> {
        val asked = locations.flatMap { readable(Located(it, at(it)), emptySet()) }.distinct()
        val (bundled, always) = claimsBeside(locations)
        return (asked + bundled + always).map { Located(signedPlace(it.location), it.element) } + headerBeside.always
    }

    private fun at(location: List<Any>) = location.fold(claims as JsonElement) { value, step ->
        if (step is Int) (value as JsonArray)[step] else (value as JsonObject).getValue(step.toString())
    }

    private fun signedPlace(location: List<Any>) = location.mapIndexed { depth, step ->
        if (step is Int) opened.positions.getValue(location.subList(0, depth + 1)) else step
    }

    /** Every value a verifier can read once [withheld] is left out. An object or array left bare is one. */
    private fun readable(at: Located, withheld: Set<List<Any>>): List<Located> {
        val (place, value) = at
        val children = when (value) {
            is JsonObject -> value.map { (name, member) -> Located(place + name, member) }
            is JsonArray -> value.mapIndexed { index, item -> Located(place + index, item) }
            else -> return listOf(at)
        }.filter { it.location !in withheld }
        if (children.isEmpty()) return listOf(Located(place, if (value is JsonArray) JsonArray(emptyList()) else JsonObject(emptyMap())))
        return children.flatMap { readable(it, withheld) }
    }

    companion object {
        /** The top-level claims about the credential. Any other name is taken to be about the person. */
        private val TECHNICAL = setOf("iss", "vct", "vct#integrity", "iat", "nbf", "exp", "cnf", "status")

        /** The header members about the signature itself (RFC 7515 section 4.1). Any other may be a claim. */
        private val HEADER = setOf("alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit")

        /** The claims an SD-JWT VC keeps out of its disclosures, members included (draft-ietf-oauth-sd-jwt-vc-28 section 2.2.2.3). */
        private val NEVER_HIDDEN = TECHNICAL - "iat" + "aka_vcts"

        /** [credential] if it is an SD-JWT VC of [type] bound to [holderKey]; otherwise refused. */
        fun parse(ref: String, type: String, holderKey: EcPublicKey, credential: String): HeldSdJwt {
            val parts = credential.split('~')
            if (parts.size < 2 || parts.last().isNotEmpty()) throw malformed("is not an issuer JWT and its disclosures")
            val jwt = parts.first().split('.')
            if (jwt.size != 3) throw malformed("has no issuer JWT")
            val header = json(jwt[0]) as? JsonObject ?: throw malformed("has no JWT header")
            if (header["typ"].text() != Dcql.SD_JWT) throw malformed("is not typed ${Dcql.SD_JWT}")
            val alg = header["alg"].text() ?: throw malformed("names no alg")
            val x5c = (header["x5c"] as? JsonArray)?.map { it.text().orEmpty() } ?: throw malformed("has no x5c")
            val chain = try {
                X509Trust.parse(x5c)
            } catch (_: Refused) {
                throw malformed("has a malformed x5c")
            }
            val payload = json(jwt[1]) as? JsonObject ?: throw malformed("has no JWT payload")
            val opened = Disclosures(parts.subList(1, parts.size - 1)).open(payload)
            val (claims, disclosures) = opened
            if (disclosures.any { it.location.first() in NEVER_HIDDEN }) throw malformed("hides a claim about itself in a disclosure")
            if (claims["vct"].text() != type) throw malformed("is of another type")
            val bound = try {
                EcPublicKey.fromJwk((claims["cnf"] as? JsonObject)?.get("jwk") as? JsonObject ?: throw notBound())
            } catch (_: IllegalArgumentException) {
                throw notBound()
            }
            if (bound != holderKey) throw notBound()
            return HeldSdJwt(ref, type, chain, JsonPrimitive(alg), header, opened, parts.dropLast(1))
        }

        private fun notBound() = Refused("provision_key_mismatch", "the credential is not bound to the key made for it")

        internal fun malformed(what: String) = Refused("provision_format", "the SD-JWT VC $what")

        internal fun json(part: String): JsonElement = try {
            val text = Base64.getUrlDecoder().decode(part).decodeToString(throwOnInvalidSequence = true)
            StrictJson.parse(text, Int.MAX_VALUE, Bounds.JSON_DEPTH)
        } catch (_: CharacterCodingException) {
            throw malformed("has a part that is not UTF-8")
        } catch (_: IllegalArgumentException) {
            throw malformed("has a part that is not base64url JSON")
        }
    }
}

/** The claims with every disclosure in its place. [positions] has the signed index of each array element, digests counted. */
private data class Opened(val claims: JsonObject, val disclosures: List<Leaf>, val positions: Map<List<Any>, Int>)

/** RFC 9901 section 7.1: puts each disclosure where its digest stands and records the place. */
private class Disclosures(raws: List<String>) {
    private class Entry(val raw: String, val name: String?, val value: JsonElement)

    private val byDigest = raws.associate { raw ->
        val parts = HeldSdJwt.json(raw) as? JsonArray
        val entry = when (parts?.size) {
            2 -> Entry(raw, null, parts[1])
            3 -> Entry(raw, parts[1].text() ?: throw HeldSdJwt.malformed("has a disclosure with no claim name"), parts[2])
            else -> throw HeldSdJwt.malformed("has a malformed disclosure")
        }
        sha256(raw) to entry
    }
    private val count = raws.size
    private val placed = linkedMapOf<String, Leaf>()
    private val positions = mutableMapOf<List<Any>, Int>()

    fun open(payload: JsonObject): Opened {
        val algorithm = payload["_sd_alg"]
        if (algorithm != null && algorithm.text() != "sha-256") throw HeldSdJwt.malformed("hashes with an unsupported _sd_alg")
        val claims = place(JsonObject(payload - "_sd_alg"), emptyList(), 0) as JsonObject
        if (placed.size != count) throw HeldSdJwt.malformed("has a disclosure no digest stands for, or one twice")
        return Opened(claims, placed.values.toList(), positions)
    }

    private fun reveal(digest: String, entry: Entry, at: List<Any>, depth: Int): JsonElement {
        if (placed.put(digest, Leaf(at, entry.raw)) != null) throw HeldSdJwt.malformed("repeats a digest")
        return place(entry.value, at, depth)
    }

    private fun place(value: JsonElement, at: List<Any>, depth: Int): JsonElement {
        if (depth > Bounds.JSON_DEPTH) throw HeldSdJwt.malformed("is nested too deeply")
        return when (value) {
            is JsonObject -> openObject(value, at, depth)
            is JsonArray -> openArray(value, at, depth)
            else -> value
        }
    }

    private fun openObject(value: JsonObject, at: List<Any>, depth: Int): JsonObject {
        val members = linkedMapOf<String, JsonElement>()
        for ((name, member) in value) {
            if (name == "...") throw HeldSdJwt.malformed("has a claim named with an ellipsis")
            if (name != "_sd") members[name] = place(member, at + name, depth + 1)
        }
        val digests = value["_sd"]?.let { it as? JsonArray ?: throw HeldSdJwt.malformed("has a malformed _sd") }
        for (item in digests.orEmpty()) {
            val digest = item.text() ?: throw HeldSdJwt.malformed("has a malformed _sd")
            // A digest with no disclosure is a decoy, or a claim the issuer withheld.
            val entry = byDigest[digest] ?: continue
            val name = entry.name
            if (name == null || name == "_sd" || name == "..." || name in members) {
                throw HeldSdJwt.malformed("has a disclosure that cannot stand where its digest does")
            }
            members[name] = reveal(digest, entry, at + name, depth + 1)
        }
        return JsonObject(members)
    }

    private fun openArray(value: JsonArray, at: List<Any>, depth: Int): JsonArray {
        val items = mutableListOf<JsonElement>()
        for ((index, item) in value.withIndex()) {
            val hidden = (item as? JsonObject)?.takeIf { it.keys == setOf("...") }?.get("...")
            if (hidden == null) {
                positions[at + items.size] = index
                items.add(place(item, at + items.size, depth + 1))
                continue
            }
            val digest = hidden.text() ?: throw HeldSdJwt.malformed("has a malformed array digest")
            val entry = byDigest[digest] ?: continue
            if (entry.name != null) throw HeldSdJwt.malformed("has a named disclosure in an array")
            positions[at + items.size] = index
            items.add(reveal(digest, entry, at + items.size, depth + 1))
        }
        return JsonArray(items)
    }
}

/** An ISO/IEC 18013-5 mdoc: the IssuerSigned structure, base64url. */
class HeldMdoc private constructor(
    ref: String,
    type: String,
    chain: List<X509Certificate>,
    override val issuerAlg: JsonPrimitive,
    private val elements: Map<Pair<String, String>, DataItem>,
    private val beside: Beside,
    override val issuerPart: ByteArray,
    private val items: Map<Pair<String, String>, ByteArray>,
) : Held(ref, Dcql.MDOC, type, chain) {
    override val issuerAlgList get() = "issuerauth_alg_values"

    // ES256 and its fully specified twin ESP256 (RFC 9864). Every MAC identifier is outside this list.
    override val holderAlgs get() = listOf(JsonPrimitive(-7L), JsonPrimitive(-9L))
    override val holderAlgList get() = "deviceauth_alg_values"
    override val holderAlgRefusal
        get() = Refused("dq_not_met", "the verifier's deviceauth_alg_values lists no signature this device key makes")
    override val names get() = elements.keys.map { it.toList() }

    /** RFC 8949 section 6.1 gives the element's JSON value. */
    override fun select(path: JsonArray): List<Located>? {
        val name = ClaimsPath.checkMdoc(path) ?: return null
        val value = elements[name] ?: return null
        return listOf(Located(name.toList(), value.toJson()))
    }

    override fun leaves(locations: List<List<Any>>) = locations.map { Leaf(it, null) }

    /** Each element is signed for on its own. The mobile security object and both headers go along whole. */
    override fun beside(locations: List<List<Any>>) = beside

    override fun pieces(locations: List<List<Any>>) =
        items.filterKeys { it.toList() in locations }.map { (name, bytes) -> Piece(name.first, bytes) }

    override fun told(locations: List<List<Any>>) =
        elements.filterKeys { it.toList() in locations }.map { (name, value) -> Located(name.toList(), value.toJson()) } + beside.always

    companion object {
        /** The members ISO/IEC 18013-5 gives an IssuerSignedItem. */
        private val ITEM = setOf("digestID", "random", "elementIdentifier", "elementValue")

        /** The members ISO/IEC 18013-5 gives the mobile security object. */
        private val TECHNICAL =
            setOf("version", "digestAlgorithm", "valueDigests", "deviceKeyInfo", "docType", "validityInfo", "status")

        /** The members it gives two of those. It names keyInfo too, but leaves what stands there to the issuer. */
        private val INSIDE = mapOf(
            "deviceKeyInfo" to setOf("deviceKey", "keyAuthorizations"),
            "validityInfo" to setOf("signed", "validFrom", "validUntil", "expectedUpdate"),
        )

        /** The header members about the signature itself (RFC 9052 section 3.1, RFC 9360 section 2, RFC 9596 section 2). */
        private val HEADER = mapOf(
            1L to "alg", 2L to "crit", 3L to "content type", 4L to "kid", 5L to "IV", 6L to "Partial IV", 16L to "typ",
            32L to "x5bag", 33L to "x5chain", 34L to "x5t", 35L to "x5u",
        )

        /** [credential] if it is an mdoc of [type] bound to [holderKey]; otherwise refused. */
        fun parse(ref: String, type: String, holderKey: EcPublicKey, credential: String): HeldMdoc {
            val elements = linkedMapOf<Pair<String, String>, DataItem>()
            val items = linkedMapOf<Pair<String, String>, ByteArray>()
            val issuerPart: ByteArray
            val chain: List<X509Certificate>
            val alg: Long
            val mso: MobileSecurityObject
            val beside: Beside
            try {
                val bytes = credential.fromBase64Url()
                val issuerSigned = StrictCbor.parse(bytes)
                val written = members(bytes)
                issuerPart = written.getValue("issuerAuth")
                for ((namespace, list) in members(written.getValue("nameSpaces"))) {
                    for (item in StrictCbor.inside(list)) {
                        val element = embedded(StrictCbor.parse(item))
                        require(element.asMap.keys.map { it.asTstr }.toSet() == ITEM && hasForm(element["elementValue"]))
                        require(element["digestID"] is Uint && element["random"].majorType == MajorType.BYTE_STRING)
                        val name = namespace to element["elementIdentifier"].asTstr
                        require(elements.put(name, element["elementValue"]) == null)
                        items[name] = item
                    }
                }
                val issuerAuth = CoseSign1.fromDataItem(issuerSigned["issuerAuth"])
                val protected = StrictCbor.parse(issuerSigned["issuerAuth"].asArray[0].asBstr)
                alg = issuerAuth.protectedHeaders.getValue(CoseNumberLabel(Cose.COSE_LABEL_ALG)).asNumber
                val x5chain = issuerAuth.unprotectedHeaders.getValue(CoseNumberLabel(Cose.COSE_LABEL_X5CHAIN))
                val certificates = if (x5chain is CborArray) x5chain.items.map { it.asBstr } else listOf(x5chain.asBstr)
                chain = X509Trust.parse(certificates.map(Base64.getEncoder()::encodeToString))
                val signed = embedded(Cbor.decode(issuerAuth.payload!!))
                mso = MobileSecurityObject.fromDataItem(signed)
                beside = beside(signed, listOf(protected, issuerSigned["issuerAuth"].asArray[1]))
            } catch (_: Exception) {
                throw Refused("provision_format", "the mdoc is not an IssuerSigned structure this engine reads")
            }
            if (mso.docType != type) throw Refused("provision_format", "the mdoc is of another type")
            if (mso.deviceKey != holderKey) {
                throw Refused("provision_key_mismatch", "the credential is not bound to the key made for it")
            }
            return HeldMdoc(ref, type, chain, JsonPrimitive(alg), elements, beside, issuerPart, items)
        }

        /** The values of the map in [bytes] by their names, as written. */
        private fun members(bytes: ByteArray) =
            StrictCbor.inside(bytes).chunked(2).associate { (name, value) -> StrictCbor.parse(name).asTstr to value }

        /** The item inside a tag 24 byte string. */
        private fun embedded(item: DataItem): DataItem {
            require(item is Tagged && item.tagNumber == Tagged.ENCODED_CBOR)
            return StrictCbor.parse((item.taggedItem as Bstr).value)
        }

        /** What the security object [signed] and the [headers] tell: a member listed above by name, any other with its value. */
        private fun beside(signed: DataItem, headers: List<DataItem>): Beside {
            val technical = mutableListOf<String>()
            val always = mutableListOf<Located>()
            fun list(value: DataItem, vararg location: String) {
                require(hasForm(value))
                always += Located(location.asList(), value.toJson())
            }
            for ((key, value) in signed.asMap) {
                val name = key.asTstr
                if (name in TECHNICAL) technical += name else list(value, name)
                val known = INSIDE[name] ?: continue
                for ((inner, more) in value.asMap) if (inner.asTstr !in known) list(more, name, inner.asTstr)
            }
            for ((key, value) in headers.flatMap { it.asMap.entries }) {
                require(hasForm(key))
                val name = if (key is Tstr) null else HEADER[key.asNumber]
                if (name != null) technical += name else list(value, if (key is Tstr) key.value else key.asNumber.toString())
            }
            return Beside(emptyList(), always, technical.distinct())
        }

        /** Whether the JSON form of [item] keeps all it says (RFC 8949 section 6.1 names what does not). */
        private fun hasForm(item: DataItem): Boolean = when (item) {
            is CborMap -> (item.toJson() as JsonObject).size == item.items.size &&
                item.items.all { (name, value) -> hasForm(name) && hasForm(value) }
            is CborArray -> item.items.all(::hasForm)
            is Tagged -> hasForm(item.taggedItem)
            is CborFloat -> item.asFloat.isFinite()
            is CborDouble -> item.asDouble.isFinite()
            is Uint -> item.value <= Long.MAX_VALUE.toULong()
            is Nint -> item.value in 1UL..(Long.MAX_VALUE.toULong() + 1UL)
            is Simple -> item == Simple.FALSE || item == Simple.TRUE || item == Simple.NULL
            else -> true
        }
    }
}
