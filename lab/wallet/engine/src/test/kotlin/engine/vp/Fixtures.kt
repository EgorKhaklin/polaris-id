// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.engineStorage
import kotlinx.coroutines.runBlocking
import kotlinx.datetime.LocalDate
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.cbor.toDataItemFullDate
import org.multipaz.cose.CoseNumberLabel
import org.multipaz.cose.CoseSign1
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.Signature
import org.multipaz.mdoc.mso.MobileSecurityObject
import org.multipaz.prompt.Reason
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.net.URLDecoder
import java.net.URLEncoder
import java.security.KeyPair
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.time.temporal.ChronoUnit.DAYS

// ---------------------------------------------------------------------- the credentials

/** The PID's claims, each selectively disclosable down to every member and element. */
val PID_CLAIMS = obj(
    "given_name" to "Erika",
    "family_name" to "Mustermann",
    "birthdate" to "1984-08-12",
    "place_of_birth" to obj("locality" to "Berlin", "region" to "Berlin Region", "country" to "DE"),
    "nationalities" to arr("DE", "FR"),
    "issuing_authority" to "Test Authority",
    "issuing_country" to "DE",
    "picture" to "data:image/png;base64,iVBORw0KGgo=",
)

val IDENTITY_CLAIMS = obj("given_name" to "Erika", "family_name" to "Mustermann")

val MDL_ELEMENTS: Map<String, DataItem> = linkedMapOf(
    "family_name" to Tstr("Mustermann"),
    "given_name" to Tstr("Erika"),
    "birth_date" to LocalDate(1984, 8, 12).toDataItemFullDate(),
    "issue_date" to LocalDate(2026, 1, 2).toDataItemFullDate(),
    "expiry_date" to LocalDate(2031, 1, 2).toDataItemFullDate(),
    "issuing_country" to Tstr("DE"),
    "issuing_authority" to Tstr("Test Authority"),
    "document_number" to Tstr("T-000-000"),
    "portrait" to Bstr(byteArrayOf(1, 2, 3)),
    "driving_privileges" to buildCborArray { add(buildCborMap { put("vehicle_category_code", "B") }) },
    "un_distinguishing_sign" to Tstr("D"),
    "age_over_18" to true.toDataItem(),
    "age_in_years" to 42.toDataItem(),
)

private fun random(size: Int) = ByteArray(size).also(SecureRandom()::nextBytes)

fun signJws(header: JsonObject, payload: JsonObject, key: PrivateKey): String {
    val input = listOf(header, payload).joinToString(".") { it.toString().encodeToByteArray().toBase64Url() }
    return "$input.${es256(key, input.encodeToByteArray()).toBase64Url()}"
}

/**
 * An SD-JWT VC of [type] over [claims], every member and element behind its own disclosure and one
 * decoy digest beside them. The claims named in [whole] have one disclosure each, and no claim is
 * hidden further down than [depth]. [plain] is readable without any. A claim about the credential
 * itself is hidden if [claims] names it.
 */
fun issueSdJwt(
    type: String, holder: JsonObject, claims: JsonObject, plain: JsonObject = obj(), whole: Set<String> = emptySet(),
    chain: List<X509Certificate> = listOf(Pki.sdJwtCertificate), depth: Int = Int.MAX_VALUE,
): String {
    val disclosures = mutableListOf<String>()
    fun disclose(vararg parts: JsonElement): String {
        val salted = JsonArray(listOf(json(random(16).toBase64Url())) + parts)
        val disclosure = salted.toString().encodeToByteArray().toBase64Url()
        disclosures += disclosure
        return sha256(disclosure.encodeToByteArray()).toBase64Url()
    }
    fun hide(value: JsonElement, levels: Int): JsonElement = when {
        levels == 0 -> value
        value is JsonObject -> obj("_sd" to value.map { (name, member) -> disclose(json(name), hide(member, levels - 1)) }.sorted())
        value is JsonArray -> JsonArray(value.map { obj("..." to disclose(hide(it, levels - 1))) })
        else -> value
    }
    val digests = claims.map { (name, value) -> disclose(json(name), hide(value, if (name in whole) 0 else depth)) }.sorted() +
        random(32).toBase64Url()
    val body = obj(
        "vct" to type, "iss" to "https://issuer.test.example", "iat" to T0.epochSecond,
        "exp" to T0.plus(30, DAYS).epochSecond, "cnf" to obj("jwk" to holder), "_sd_alg" to "sha-256", "_sd" to digests,
    )
    val header = obj("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to chain.map(::derBase64))
    val jwt = signJws(header, JsonObject(body - claims.keys + plain), Pki.sdJwtSigner.keys.private)
    return (listOf(jwt) + disclosures).joinToString("~", postfix = "~")
}

/** An mdoc of [type]. [more] is added to the members of its mobile security object. */
fun issueMdoc(
    type: String, holder: JsonObject, elements: Map<String, DataItem>, more: Map<String, DataItem> = emptyMap(),
    chain: List<X509Certificate> = listOf(Pki.documentSignerCertificate),
): String {
    val items = elements.entries.mapIndexed { id, (name, value) ->
        val item = buildCborMap {
            put("digestID", id)
            put("random", random(16))
            put("elementIdentifier", name)
            put("elementValue", value)
        }
        Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(item)))
    }
    val digests = items.withIndex().associate { (id, item) -> id.toLong() to ByteString(sha256(Cbor.encode(item))) }
    fun day(days: Long) = kotlin.time.Instant.fromEpochSeconds(T0.plus(days, DAYS).epochSecond)
    val mso = MobileSecurityObject(
        version = "1.0", docType = type, signedAt = day(0), validFrom = day(0), validUntil = day(29), expectedUpdate = null,
        digestAlgorithm = Algorithm.SHA256, valueDigests = mapOf(MDL_NAMESPACE to digests), deviceKey = EcPublicKey.fromJwk(holder),
    ).toDataItem()
    val signed = buildCborMap {
        for ((name, value) in mso.asMap) put(name, value)
        for ((name, value) in more) put(name, value)
    }
    val payload = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(signed))))
    val protected = Cbor.encode(buildCborMap { put(1L, -7) })
    val input = Cbor.encode(buildCborArray { add("Signature1"); add(protected); add(ByteArray(0)); add(payload) })
    val certificates = chain.map { Bstr(it.encoded) }
    val issuerAuth = CoseSign1(
        protectedHeaders = mapOf(CoseNumberLabel(1) to (-7).toDataItem()),
        unprotectedHeaders = mapOf(CoseNumberLabel(33) to (certificates.singleOrNull() ?: buildCborArray { certificates.forEach { add(it) } })),
        signature = es256(Pki.documentSigner.keys.private, input),
        payload = payload,
    )
    val issuerSigned = buildCborMap {
        put("nameSpaces", buildCborMap { put(MDL_NAMESPACE, buildCborArray { items.forEach { add(it) } }) })
        put("issuerAuth", issuerAuth.toDataItem())
    }
    return Cbor.encode(issuerSigned).toBase64Url()
}

// ---------------------------------------------------------------------- a wallet that counts

/** Counts every signature the holder keys make. */
class CountingSecureArea(private val inner: SecureArea) : SecureArea by inner {
    var signs = 0
        private set

    override suspend fun sign(alias: String, dataToSign: ByteArray, unlockReason: Reason): Signature {
        signs++
        return inner.sign(alias, dataToSign, unlockReason)
    }
}

/** Credentials in a store that counts its reads, over keys that count their signatures. */
class Wallet {
    private val area = CountingSecureArea(runBlocking { SoftwareSecureArea.create(engineStorage()) })
    val signs get() = area.signs
    var reads = 0
        private set
    val custody = Custody(area)
    val store = Store(custody) { reads++ }

    fun add(format: String, type: String, issue: (JsonObject) -> String): String = runBlocking {
        val (ref, key) = store.begin(format, type)
        store.finish(ref, issue(key))
        ref
    }

    fun addSdJwt(type: String, claims: JsonObject) = add("dc+sd-jwt", type) { issueSdJwt(type, it, claims) }
    fun addMdoc(elements: Map<String, DataItem>) = add("mso_mdoc", MDL_TYPE) { issueMdoc(MDL_TYPE, it, elements) }

    companion object {
        /** The store of the request rows: a PID, an identity credential and an mDL, in that order. */
        fun full() = Wallet().apply {
            addSdJwt(PID_TYPE, PID_CLAIMS)
            addSdJwt(IDENTITY_TYPE, IDENTITY_CLAIMS)
            addMdoc(MDL_ELEMENTS)
        }
    }
}

// ---------------------------------------------------------------------- a request being served

/** One request: a template, the changes a row makes to it, and the endpoint that serves it. */
class Exchange(template: Template) : Transport {
    var header = template.header
    var claims = template.claims
    val url = linkedMapOf("client_id" to "", "request_uri" to template.requestUri)
        .apply { template.method?.let { put("request_uri_method", it) } }

    var policy = Policy()
    var anchors = listOf(Pki.anchor)
    var signer: (ByteArray) -> ByteArray = { es256(Pki.verifier.keys.private, it) }

    /** The wallet_nonce the object carries, given the one posted. */
    var echo: (String) -> String? = { it }
    var headerText: (JsonObject) -> String = { it.toString() }
    var claimsText: (JsonObject) -> String = { it.toString() }
    var wire: (String) -> String = { it }
    var reply: (String) -> HttpReply = { served(it) }
    var fetchSeconds = 0L
    var posted: () -> HttpReply = { served("{}", type = "application/json") }
    var now: Instant = T0
    var nanos = 0L

    /** Everything sent, in order, and the digest named beside each post. */
    val events = mutableListOf<HttpRequest>()
    val hashes = mutableListOf<String>()

    init {
        identity(Pki.leaf)
    }

    fun set(path: String, value: Any?) { claims = claims.with(path, value) }
    fun remove(path: String) { claims = claims.without(path) }
    fun setHeader(name: String, value: Any?) { header = header.with(name, value) }

    /** The client_id, in the object and in the URL. */
    fun clientId(value: String) {
        set("client_id", value)
        if ("iss" in claims) set("iss", value)
        url["client_id"] = value
    }

    /** Presents [chain], leaf first, under its own x509_hash. */
    fun identity(vararg chain: X509Certificate, keys: KeyPair? = null) {
        setHeader("x5c", chain.map(::derBase64))
        clientId("x509_hash:${x509Hash(chain.first())}")
        if (keys != null) signer = { es256(keys.private, it) }
    }

    fun launchUrl() = "haip-vp://authorize?" + url.entries.joinToString("&") { (name, value) ->
        "$name=${URLEncoder.encode(value, Charsets.UTF_8)}"
    }

    /** The signed Request Object, with the wallet_nonce the engine posted in [body]. */
    fun sign(body: ByteArray): String {
        val posted = form(body)["wallet_nonce"]
        val echoed = posted?.let(echo)
        val payload = if (echoed == null) claims else JsonObject(claims + ("wallet_nonce" to json(echoed)))
        val input = listOf(headerText(header), claimsText(payload)).joinToString(".") { it.encodeToByteArray().toBase64Url() }
        return wire("$input.${signer(input.encodeToByteArray()).toBase64Url()}")
    }

    override fun fetch(request: HttpRequest): HttpReply {
        events += request
        nanos += fetchSeconds * 1_000_000_000
        return reply(sign(request.body))
    }

    override fun post(request: HttpRequest, plaintextSha256: String): HttpReply {
        events += request
        hashes += plaintextSha256
        return posted()
    }

    val setup get() = Setup(anchors, policy, clock = { now }, nanoTime = { nanos })

    fun open(wallet: Wallet): Viewed = runBlocking {
        val session = Session(setup, wallet.store, wallet.custody, this@Exchange) {}
        session.handle(obj("op" to "unlock"))
        session.open(launchUrl())
    }

    companion object {
        const val REQUEST_TYPE = "application/oauth-authz-req+jwt"

        fun served(body: String, status: Int = 200, type: String = REQUEST_TYPE, vararg more: Pair<String, String>) =
            HttpReply(status, listOf("Content-Type" to type, *more), body.encodeToByteArray())

        fun form(body: ByteArray): Map<String, String> = body.decodeToString().split('&').filter { it.isNotEmpty() }
            .associate { it.substringBefore('=') to URLDecoder.decode(it.substringAfter('='), Charsets.UTF_8) }
    }
}

/** Flips one bit of a compact JWS's signature. */
fun flipSignature(jws: String): String {
    val signature = jws.substringAfterLast('.').fromBase64Url()
    signature[signature.lastIndex] = (signature.last().toInt() xor 1).toByte()
    return jws.substringBeforeLast('.') + "." + signature.toBase64Url()
}
