// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Algorithms
import engine.Format
import engine.Refused
import engine.verifyWith
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.doubleOrNull
import kotlinx.serialization.json.put
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.X509Cert
import org.multipaz.util.toBase64Url
import java.net.URI
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

/** Where a refusal stopped the session. */
enum class Stage(val label: String) { STORE_READ("store read"), CONSENT("consent") }

/** A request every check passed. Each value comes from the signed Request Object and from nothing else. */
class VerifiedRequest(
    val clientId: String,
    val nonce: String,
    val state: String?,
    val responseUri: String,
    val responseKey: ResponseKey.Chosen,
    val query: Dcql.Query,
    val formats: JsonObject?,
    val leaf: X509Certificate,
    val times: Times,
)

/** A Request Object's own time limits, in seconds since the epoch (RFC 7519 sections 4.1.4 to 4.1.6). */
class Times(val exp: Double?, val nbf: Double?, val iat: Double?) {
    /** Which limit [now] is outside of, or null. */
    fun fault(now: Instant): String? {
        val seconds = now.epochSecond + now.nano / 1e9
        return when {
            exp != null && seconds >= exp -> "exp has passed"
            nbf != null && seconds < nbf -> "nbf is still to come"
            iat != null && iat > seconds + 300 -> "iat is in the future"
            else -> null
        }
    }
}

/** The one error that may leave after the holder has seen the refusal, and where it goes. */
class Answer(val error: String, val state: String?, val responseUri: String, val responseKey: ResponseKey.Chosen) {
    /** The text that is sealed (OpenID4VP 1.0 section 8.5). */
    val text get() = buildJsonObject {
        put("error", error)
        state?.let { put("state", it) }
    }.toString()
}

/** What an authenticated verifier asked with: a refusal after this point can be shown with a name. */
class Verifier(val leaf: X509Certificate, val responseHost: String?)

/** A refusal with its stage. [answer] is null when nothing may leave, [verifier] when nobody authenticated. */
class Stopped(val refused: Refused, val stage: Stage, val answer: Answer?, val verifier: Verifier?) :
    Exception(refused.message)

/**
 * The checks on a launch URL, the Request Object it points to and that object's claims, in the
 * order OpenID4VP 1.0, HAIP 1.0 and RFC 9101 need them. The first that fails names the refusal.
 */
class RequestGate(
    anchors: List<X509Certificate>,
    private val policy: Policy,
    private val transport: Transport,
    private val clock: () -> Instant,
    private val nanoTime: () -> Long,
) {
    private val trust = X509Trust(anchors)

    suspend fun open(url: String): VerifiedRequest {
        val now: Instant
        val leaf: X509Certificate
        val claims: JsonObject
        try {
            val launch = LaunchUrl.parse(url)
            val walletNonce = if (launch.method == Method.POST) freshNonce() else null
            val compact = fetch(Requests.fetch(launch, walletNonce))
            now = clock()
            val (signer, payload) = verify(compact, now)
            leaf = signer
            claims = parseObject(payload, "the Request Object's payload")
            authenticate(claims, launch.clientId, leaf, walletNonce)
        } catch (e: Refused) {
            throw Stopped(e, Stage.STORE_READ, answer = null, verifier = null)
        }
        return try {
            judge(claims, leaf, now)
        } catch (e: Refused) {
            throw Stopped(e, Stage.STORE_READ, answer(e.code, claims, leaf), Verifier(leaf, responseHost(claims)))
        }
    }

    private fun freshNonce() = ByteArray(32).also(SecureRandom()::nextBytes).toBase64Url()

    // ------------------------------------------------------------------ the fetch

    private fun fetch(request: HttpRequest): String {
        val started = nanoTime()
        val reply = transport.fetch(request)
        if (nanoTime() - started > Bounds.EXCHANGE_MILLIS * 1_000_000) {
            throw Refused("fetch_timeout", "fetching request_uri took over ${Bounds.EXCHANGE_MILLIS / 1000} s")
        }
        // Each header line carries ": " and a line end beside its name and value.
        val headerBytes = reply.headers.sumOf { (name, value) -> name.length + value.length + 4 }
        if (headerBytes > Bounds.FETCH_HEADER_BYTES || reply.body.size > Bounds.FETCH_BODY_BYTES) {
            throw Refused("fetch_oversize", "the reply from request_uri is over the size limit")
        }
        if (reply.status in 300..399) throw Refused("fetch_redirect", "request_uri answered with a redirect")
        if (reply.status != 200) throw Refused("fetch_status", "request_uri did not answer 200")
        val types = reply.headers.filter { it.first.equals("Content-Type", ignoreCase = true) }.map { it.second }
        val type = types.singleOrNull()?.substringBefore(';')?.trim()
        if (!type.equals("application/oauth-authz-req+jwt", ignoreCase = true)) {
            throw Refused("fetch_content_type", "the reply from request_uri is not a signed Request Object by its media type")
        }
        return utf8(reply.body) ?: throw notCompact()
    }

    // ------------------------------------------------------------------ the signed object

    private suspend fun verify(compact: String, now: Instant): Pair<X509Certificate, ByteArray> {
        val parts = compact.split('.')
        if (parts.size == 5) throw Refused("ro_encrypted", "the Request Object is encrypted and no key was offered for that")
        if (parts.size != 3 || parts[0].isEmpty() || parts[1].isEmpty()) throw notCompact()
        val (headerBytes, _, _) = parts.map { decodeBase64Url(it) ?: throw notCompact() }

        val header = parseObject(headerBytes, "the Request Object's header")
        if (header["typ"].text() != "oauth-authz-req+jwt") {
            throw Refused("ro_typ", "the Request Object's typ is not oauth-authz-req+jwt")
        }
        // The key decides the algorithm, so the certificate is read here. A malformed x5c has no
        // key to compare with; it is refused by its own name below, after crit.
        val x5c = (header["x5c"] as? JsonArray)?.map { it.text() }
        val chain = try {
            Result.success(X509Trust.parse(x5c.orEmpty().map { it.orEmpty() }))
        } catch (e: Refused) {
            Result.failure(e)
        }
        val key = chain.getOrNull()?.let { requestKey(it.first(), header["alg"].text()) }
        if ("crit" in header) throw Refused("ro_crit", "the Request Object's header names crit")
        val certificates = chain.getOrThrow()
        trust.check(certificates, now)
        val payload = try {
            verifyWith(Format.JWS, compact.encodeToByteArray(), checkNotNull(key), policy.profile)
        } catch (_: Refused) {
            throw Refused("ro_signature", "the Request Object's signature does not verify under its certificate")
        }
        return certificates.first() to payload
    }

    /** The leaf's public key, if its row is in the profile and [alg] is that row's label. */
    private fun requestKey(leaf: X509Certificate, alg: String?): PublicKey {
        val refusal = Refused("ro_alg", "the Request Object's alg is not the one its certificate's key signs with here")
        val key = try {
            X509Cert(ByteString(leaf.encoded)).publicKey
        } catch (_: Exception) {
            throw refusal
        }
        val row = try {
            Algorithms.forKey(key)
        } catch (_: Refused) {
            throw refusal
        }
        if (policy.profile !in row.profiles || alg != row.jose) throw refusal
        return key
    }

    // ------------------------------------------------------------------ the claims

    /** Who asked, and that they answer this fetch. Nothing may leave before these pass. */
    private fun authenticate(claims: JsonObject, urlClientId: String, leaf: X509Certificate, walletNonce: String?) {
        val clientId = claims["client_id"].text()
            ?: throw Refused("ci_object_missing", "the Request Object has no client_id")
        if (clientId != urlClientId) throw Refused("ci_mismatch", "the Request Object's client_id is not the launch URL's")
        X509Trust.checkHash(leaf, clientId.substringAfter(':'))
        if (walletNonce != null) {
            val echoed = claims["wallet_nonce"] ?: throw Refused("wn_missing", "the Request Object has no wallet_nonce")
            if (echoed.text() != walletNonce) {
                throw Refused("wn_mismatch", "the Request Object's wallet_nonce is not the one sent")
            }
        }
    }

    private fun judge(claims: JsonObject, leaf: X509Certificate, now: Instant): VerifiedRequest {
        val times = times(claims)
        times.fault(now)?.let { throw Refused("ro_time", it) }
        checkAudience(claims["aud"])
        if ("request" in claims || "request_uri" in claims) {
            throw Refused("ro_nested_request", "the Request Object carries request or request_uri")
        }
        val responseType = claims["response_type"].text() ?: throw Refused("rt_missing", "response_type is absent or not a string")
        if (responseType != "vp_token") throw Refused("rt_response_type", "response_type is not vp_token")
        checkMode(claims)
        val responseUri = responseUri(claims)
        checkHost(claims, leaf)
        if ("redirect_uri" in claims) throw Refused("ru_redirect_uri", "redirect_uri is present beside response_uri")
        val nonce = claims["nonce"].text()
        if (nonce == null || !opaque.matches(nonce)) {
            throw Refused("ns_nonce", "nonce is absent, empty or outside the URL-safe characters")
        }
        val state = claims["state"]?.let {
            it.text()?.takeIf(opaque::matches) ?: throw Refused("ns_state", "state is empty or outside the URL-safe characters")
        }
        if (nonce.length > Bounds.NONCE_CHARS || state.orEmpty().length > Bounds.STATE_CHARS) {
            throw Refused("ns_bound", "nonce or state is over this wallet's limit")
        }
        if (state == null && Dcql.asksForUnbound(claims["dcql_query"])) {
            throw Refused("ns_state_required", "a credential is asked for without holder binding and state is absent")
        }
        if ("transaction_data" in claims) throw Refused("td_present", "transaction_data is not supported")
        val dcql = claims["dcql_query"]
        if ("scope" in claims) {
            if (dcql == null) throw Refused("dq_scope", "the query is named by scope, and this wallet knows no scope")
            throw Refused("dq_and_scope", "scope is present beside dcql_query")
        }
        if (dcql == null) throw Refused("dq_missing", "dcql_query is absent")
        val query = Dcql.parse(dcql)
        val key = responseKey(claims)
        val formats = metadata(claims)["vp_formats_supported"] as? JsonObject
        if (formats == null && policy.strictVerifierRules) {
            throw Refused("vf_missing", "client_metadata has no vp_formats_supported")
        }
        return VerifiedRequest(
            claims["client_id"].text()!!, nonce, state, responseUri, key, query, formats, leaf, times,
        )
    }

    private fun times(claims: JsonObject): Times {
        fun time(name: String): Double? = claims[name]?.let {
            (it as? JsonPrimitive)?.takeIf { value -> !value.isString }?.doubleOrNull?.takeIf(Double::isFinite)
                ?: throw Refused("ro_time", "$name is not a time")
        }
        return Times(time("exp"), time("nbf"), time("iat"))
    }

    private fun checkAudience(aud: JsonElement?) {
        if (aud == null) return
        val values = if (aud is JsonArray) aud.map { it.text() } else listOf(aud.text())
        if (null in values || "https://self-issued.me/v2" !in values) {
            throw Refused("ro_aud", "aud does not name a self-issued wallet")
        }
    }

    // The next four also decide, after any later or earlier failure, whether an error may leave.

    private fun checkMode(claims: JsonObject) {
        if (claims["response_mode"].text() != "direct_post.jwt") {
            throw Refused("rm_response_mode", "response_mode is not direct_post.jwt")
        }
    }

    private fun responseUri(claims: JsonObject): String {
        val value = claims["response_uri"].text() ?: throw Refused("ru_missing", "response_uri is absent")
        return when (AddressRule.fault(value)) {
            null -> value
            AddressRule.Fault.NOT_ABSOLUTE -> throw Refused("ru_not_absolute", "response_uri is not an absolute URI with a host")
            AddressRule.Fault.NOT_HTTPS -> throw Refused("ru_not_https", "response_uri is not https")
            AddressRule.Fault.ADDRESS -> throw Refused("ru_address", "response_uri names a host outside public address space")
        }
    }

    private fun checkHost(claims: JsonObject, leaf: X509Certificate) {
        if (policy.responseHostRule && responseHost(claims) !in Consent.dnsNames(leaf)) {
            throw Refused("ru_host", "response_uri's host is not a name in the verifier's certificate")
        }
    }

    private fun responseKey(claims: JsonObject) = ResponseKey.choose(metadata(claims), policy)

    private fun metadata(claims: JsonObject) = claims["client_metadata"] as? JsonObject ?: JsonObject(emptyMap())

    private fun responseHost(claims: JsonObject): String? = try {
        URI(responseUri(claims)).host
    } catch (_: Refused) {
        null
    }

    /**
     * What may leave after a refusal of an authenticated request: one error, if the mode is ours,
     * the address and its host passed their checks and there is a key to seal it under. The checks
     * run here whether or not the refusal came before them.
     */
    private fun answer(code: String, claims: JsonObject, leaf: X509Certificate): Answer? = try {
        checkMode(claims)
        checkHost(claims, leaf)
        val state = claims["state"].text()?.takeIf { it.length <= Bounds.STATE_CHARS && opaque.matches(it) }
        Answer(errorCode(code), state, responseUri(claims), responseKey(claims))
    } catch (_: Refused) {
        null
    }

    /** A refusal of [request] at the consent stage. The store was read, so the word is the one a denial sends. */
    fun atConsent(refused: Refused, request: VerifiedRequest) = Stopped(
        refused, Stage.CONSENT, Answer("access_denied", request.state, request.responseUri, request.responseKey),
        Verifier(request.leaf, URI(request.responseUri).host),
    )

    /**
     * The word for a refusal before the store is read. A clause's own word leaves only where a clause
     * calls the request itself wrong: OpenID4VP 1.0 section 8.5, and RFC 6749 section 4.1.2.1, which it
     * builds on. This wallet's limits, clock and options are no fault of the request, and a code
     * that is not listed is access_denied.
     *
     * Not for the Digital Credentials API. There a platform may start only a wallet that can answer, so
     * any error, whatever its word, can tell that the holder has the credential (section 15.9.2).
     */
    private fun errorCode(code: String) = when (code.takeIf { policy.clauseErrors }) {
        "ru_redirect_uri", "rt_missing", "ns_nonce", "ns_state", "ns_state_required", "dq_missing",
        "dq_credentials", "dq_id", "dq_set", "dq_meta", "dq_path", "dq_claim_id", "dq_claim_sets", "dq_values",
        -> "invalid_request"
        "td_present" -> "invalid_transaction_data"
        else -> "access_denied"
    }

    // ------------------------------------------------------------------ reading

    private fun notCompact() = Refused("ro_not_compact", "the Request Object is not a compact JWS")

    private fun parseObject(bytes: ByteArray, what: String): JsonObject {
        val text = utf8(bytes) ?: throw Refused("ro_json", "$what is not UTF-8")
        val value = try {
            StrictJson.parse(text, Bounds.FETCH_BODY_BYTES, Bounds.JSON_DEPTH)
        } catch (e: StrictJsonException) {
            throw Refused("ro_json", "$what is not strict JSON (${e.reason})")
        }
        return value as? JsonObject ?: throw Refused("ro_json", "$what is not a JSON object")
    }

    private fun utf8(bytes: ByteArray): String? = try {
        bytes.decodeToString(throwOnInvalidSequence = true)
    } catch (_: CharacterCodingException) {
        null
    }

    /** Base64url without padding, in its one canonical spelling. */
    private fun decodeBase64Url(part: String): ByteArray? = try {
        Base64.getUrlDecoder().decode(part).takeIf { it.toBase64Url() == part }
    } catch (_: IllegalArgumentException) {
        null
    }

    /** What nonce and state may be made of (OpenID4VP 1.0 section 5.2). */
    private val opaque = Regex("[A-Za-z0-9._~-]+")
}
