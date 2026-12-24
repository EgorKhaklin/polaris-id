// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.vp.W.W1
import engine.vp.W.W2
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.x509.Extension
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.multipaz.util.toBase64Url
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.RSAPublicKey
import java.util.HexFormat
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull

/**
 * One request per row, each one change away from its twin. W1 asks for an SD-JWT VC and W2 for an
 * mdoc. A comment names the mutant that turns a row, or the rows under it, red.
 */
class RequestRowsTest {
    /** What an accepted request shows: the view's claims, the key and enc the response is sealed under. */
    private class Shown(w: W, waltid: Boolean) {
        var claims = if (waltid) emptyList() else listOf("family_name" to "Mustermann", "given_name" to "Erika")
        var enc = "A256GCM"
        var key: KeyPair = Pki.encryption
        var holderAlg: JsonElement = if (w == W1) json("ES256") else json(-7)
        var host = VERIFIER_HOST
        var retained = emptySet<String>()
    }

    private inner class Row(
        val id: String,
        val twin: String,
        val on: List<W>,
        val template: (W) -> Template,
        val change: Exchange.(W) -> Unit,
        /** Null for an accepted row. */
        val code: String?,
        val stage: Stage,
        val answer: String?,
        val named: Boolean,
        /** What a refusal shows as the place the answer would go. */
        val host: String?,
        val shown: Shown.(W) -> Unit,
    ) {
        fun check(w: W) {
            val exchange = Exchange(template(w)).apply { change(w) }
            val reads = wallet.reads
            if (code == null) checkView(w, exchange, exchange.open(wallet)) else checkRefusal(exchange)
            assertEquals(if (stage == Stage.STORE_READ) 0 else 1, wallet.reads - reads, "store reads")
            assertEquals(0, wallet.signs, "holder signatures")
            val method = if (exchange.url["request_uri_method"] == "post") "POST" else "GET"
            val fetched = if (code?.startsWith("url_") == true) emptyList() else listOf("$method ${exchange.url["request_uri"]}")
            assertEquals(fetched, exchange.events.map { "${it.method} ${it.url}" }, "transport events")
        }

        private fun checkRefusal(exchange: Exchange) {
            val stopped = assertFailsWith<Stopped> { exchange.open(wallet) }
            assertEquals(code, stopped.refused.code)
            assertEquals(stage, stopped.stage)
            assertEquals(answer, stopped.answer?.error, "the error that may leave")
            // M-refusal-host-off.
            val shown = obj("verifier" to verifier, "response_host" to host).takeIf { named }
            assertEquals(shown, stopped.verifier?.let(Consent::refusal), "what the refusal shows")
            stopped.answer?.let {
                assertEquals(exchange.claims.at("response_uri"), json(it.responseUri))
                // M-answer-state-off, M-answer-state-malformed.
                val state = exchange.claims["state"].text()?.takeIf { state -> code != "ns_state" && state.length <= 1024 }
                assertEquals(state, it.state, "the error's state")
                assertContentEquals(Thumbprint.ecP256(ecJwk(Pki.encryption)), Thumbprint.ecP256(it.responseKey.jwk))
            }
            // M-value-in-message: standard error and the refused event say what was wrong, never what was sent.
            val sent = listOf(exchange.claims, exchange.header, json(exchange.url)).flatMap(::strings).toSet() - PROTOCOL_WORDS
            assertEquals(emptyList(), sent.filter { it.length > 3 && it in stopped.refused.message.orEmpty() }, "values in the message")
        }

        private fun checkView(w: W, exchange: Exchange, viewed: Viewed) {
            val waltid = "iss" in exchange.claims
            val shown = Shown(w, waltid).apply { shown(w) }
            val request = viewed.request
            val to = request.to as Destination.Address
            assertEquals(exchange.claims["client_id"], json(to.clientId))
            assertEquals(exchange.claims["nonce"], json(request.nonce))
            assertEquals(exchange.claims["state"], request.state?.let(::json))
            assertEquals(exchange.claims["response_uri"], json(to.responseUri))
            assertEquals(shown.enc, request.responseKey.enc)
            assertContentEquals(Thumbprint.ecP256(ecJwk(shown.key)), Thumbprint.ecP256(request.responseKey.jwk))
            val match = viewed.matches.single()
            assertEquals(shown.holderAlg, match.holderAlg)
            assertEquals(shown.claims.map { listOf(MDL_NAMESPACE, it.first).takeLast(if (w == W1) 1 else 2) }.toSet(),
                match.leaves.map { it.location }.toSet(), "what would leave")
            assertEquals(
                obj(
                    "verifier" to verifier,
                    "response_host" to shown.host,
                    "credentials" to arr(
                        obj(
                            "query" to exchange.claims.at("$QUERY/id"),
                            "credential" to if (w == W2) "credential-3" else if (waltid) "credential-2" else "credential-1",
                            "others" to arr(),
                            "format" to if (w == W1) "dc+sd-jwt" else "mso_mdoc",
                            "type" to if (w == W2) MDL_TYPE else if (waltid) IDENTITY_TYPE else PID_TYPE,
                            "asked" to shown.claims.map { (name, value) ->
                                val claim = mapOf("path" to path(w, name), "values" to arr(value))
                                if (w == W1) claim else claim + ("intent_to_retain" to (name in shown.retained))
                            },
                            "bundled" to arr(),
                            "always" to arr(),
                            "technical" to if (w == W1) arr("vct", "iss", "iat", "exp", "cnf", "alg", "typ", "x5c") else {
                                arr("version", "digestAlgorithm", "docType", "valueDigests", "deviceKeyInfo", "validityInfo", "alg", "x5chain")
                            },
                        ),
                    ),
                ),
                viewed.view,
            )
        }
    }

    private fun strings(value: JsonElement): List<String> = when (value) {
        is JsonObject -> value.values.flatMap(::strings)
        is JsonArray -> value.flatMap(::strings)
        else -> listOfNotNull(value.text())
    }

    private val verifier = obj(
        "organization" to "Test Verifier Organization",
        "common_name" to "Test Verifier Service",
        "dns_names" to arr(VERIFIER_HOST),
    )
    private val both = listOf(W1, W2)
    private val eudi: (W) -> Template = { Templates.eudi(it) }
    private val get: (W) -> Template = { Templates.eudi(it, "get") }
    private val waltid = Templates::waltid
    private val rows = mutableListOf<Row>()

    /** A request that ends in a view. */
    private fun shows(
        id: String, twin: String, on: List<W> = both, template: (W) -> Template = eudi,
        shown: Shown.(W) -> Unit = {}, change: Exchange.(W) -> Unit = {},
    ) {
        rows += Row(id, twin, on, template, change, null, Stage.CONSENT, null, true, null, shown)
    }

    /** Refused before the verifier authenticated: nothing may leave and nobody is named. */
    private fun unknown(
        id: String, code: String, twin: String = "c", on: List<W> = both, template: (W) -> Template = eudi,
        change: Exchange.(W) -> Unit,
    ) {
        rows += Row(id, twin, on, template, change, code, Stage.STORE_READ, null, false, null) {}
    }

    /** Refused after it, before the store is read. [answer] is the error that may leave. */
    private fun refused(
        id: String, code: String, answer: String? = "access_denied", twin: String = "c", on: List<W> = both,
        template: (W) -> Template = eudi, host: String? = VERIFIER_HOST, change: Exchange.(W) -> Unit,
    ) {
        rows += Row(id, twin, on, template, change, code, Stage.STORE_READ, answer, true, host) {}
    }

    /** The same, where a clause calls the request itself wrong: RFC 6749's word leaves (OpenID4VP 1.0 section 8.5). */
    private fun malformed(
        id: String, code: String, twin: String = "c", on: List<W> = both, change: Exchange.(W) -> Unit,
    ) = refused(id, code, "invalid_request", twin, on, change = change)

    /** Refused once the store was read. */
    private fun unmet(
        id: String, twin: String = "c", code: String = "dq_not_met", on: List<W> = both, change: Exchange.(W) -> Unit,
    ) {
        rows += Row(id, twin, on, eudi, change, code, Stage.CONSENT, "access_denied", true, VERIFIER_HOST) {}
    }

    private fun path(w: W, name: String) = if (w == W1) arr(name) else arr(MDL_NAMESPACE, name)
    private fun claim(w: W, name: String, vararg more: Pair<String, Any?>) = obj("path" to path(w, name), *more)
    private fun otherLeaf() = Pki.leafFor(Party("CN=Another Verifier"))
    private fun key(keys: KeyPair, kid: String, use: String = "enc", alg: String = "ECDH-ES") =
        JsonObject(ecJwk(keys) + obj("use" to use, "alg" to alg, "kid" to kid))

    private fun Exchange.keys(vararg keys: Any?) = set("$METADATA/jwks/keys", arr(*keys))
    private fun Exchange.key(name: String, value: Any?) = set("$METADATA/jwks/keys/0/$name", value)
    private fun Exchange.formats(w: W, name: String, vararg values: Any?) =
        set("$METADATA/vp_formats_supported/${if (w == W1) "dc+sd-jwt" else "mso_mdoc"}/$name", arr(*values))

    /** A second query for [type], and the sets the two are asked for in. */
    private fun Exchange.sets(w: W, type: String, vararg sets: Pair<List<String>, Boolean>) {
        val first = claims.at(QUERY) as JsonObject
        val meta = if (w == W1) obj("vct_values" to arr(type)) else obj("doctype_value" to type)
        set("dcql_query/credentials/1", first.with("id", "other").with("meta", meta))
        set("dcql_query/credential_sets", sets.map { (ids, required) -> obj("options" to arr(ids), "required" to required) })
    }

    private fun Exchange.claimSets(vararg sets: List<String>) = set("$QUERY/claim_sets", sets.toList())
    private fun Exchange.claims(vararg claims: JsonObject) = set("$QUERY/claims", claims.toList())
    private fun id(w: W) = if (w == W1) "person" else "license"

    init {
        controls()
        requestObject()
        clientId()
        claims()
        query()
        matching()
        responseKey()
        fetch()
        accepted()
    }

    private fun controls() {
        // M-sig-skip-good, M-post-as-get.
        shows("c", twin = "ro-sig-flipped")
        shows("c-te-sd-get", twin = "rf-method-case", template = get)
        shows("c-tw", twin = "ro-anchor-in-x5c", template = waltid)
        shows("c-chain", twin = "ci-hash-of-issuer-cert") { identity(Pki.leafByIntermediate, Pki.intermediate) }
    }

    private fun requestObject() {
        // M-sig.
        unknown("ro-sig-flipped", "ro_signature") { wire = ::flipSignature }
        unknown("ro-sig-other-key", "ro_signature") {
            val other = ecKeys()
            signer = { es256(other.private, it) }
        }
        // M-jwks-key.
        unknown("ro-sig-key-from-jwks", "ro_signature", twin = "av-jwks-signing-key") {
            val other = ecKeys()
            set("$METADATA/jwks/keys/1", key(other, "signing", "sig", "ES256"))
            signer = { es256(other.private, it) }
        }
        // M-alg-header.
        unknown("ro-alg-none", "ro_alg") {
            setHeader("alg", "none")
            signer = { ByteArray(0) }
        }
        unknown("ro-alg-mac", "ro_alg") {
            setHeader("alg", "HS256")
            val key = SecretKeySpec(Pki.leaf.publicKey.encoded, "HmacSHA256")
            signer = { Mac.getInstance("HmacSHA256").run { init(key); doFinal(it) } }
        }
        unknown("ro-alg-relabeled", "ro_alg") { setHeader("alg", "ES384") }
        // M-profile.
        unknown("ag-ro-mldsa65-strict", "ro_alg") {
            val keys = mlDsa65Keys()
            identity(Pki.leafFor(Party("CN=Test Verifier Service", keys)))
            setHeader("alg", "ML-DSA-65")
            signer = { mlDsa65(keys.private, it) }
        }
        // M-typ.
        unknown("ro-typ-missing", "ro_typ") { header = header.without("typ") }
        unknown("ro-typ-wrong", "ro_typ") { setHeader("typ", "JWT") }
        // M-x5c.
        unknown("ro-x5c-missing", "ro_x5c") {
            header = JsonObject(header.without("x5c") + obj("kid" to "signing", "jwk" to ecJwk(Pki.verifier.keys)))
        }
        // M-tofu.
        unknown("ro-chain-unknown-anchor", "ro_chain") {
            val ca = Party("CN=Another CA")
            identity(Pki.leafFor(Pki.verifier, ca), certificate(ca, ca, 9) { authority() })
        }
        // M-date.
        unknown("ro-leaf-expired", "ro_cert_validity") { identity(Pki.leafFor(Pki.verifier, end = T0.minusSeconds(1))) }
        // M-selfsigned.
        unknown("ro-leaf-self-signed", "ro_leaf_self_signed") {
            val self = Pki.leafFor(Pki.verifier, Pki.verifier)
            identity(self)
            anchors = listOf(Pki.anchor, self)
        }
        // M-san-unread. The view and the host rule read these names, and neither can refuse them.
        unknown("ro-x5c-unreadable-names", "ro_x5c") {
            identity(certificate(Pki.verifier, Pki.verifierCa, 12) {
                signs()
                addExtension(Extension.subjectAlternativeName, false, byteArrayOf(4, 1, 1))
            })
        }
        // M-anchor-in.
        unknown("ro-anchor-in-x5c", "ro_anchor_in_x5c", twin = "c-tw", template = waltid) { identity(Pki.leaf, Pki.anchor) }
        // M-url-params, M-by-value.
        unknown("ro-unsigned-params", "url_request_uri_missing") {
            url -= "request_uri"
            url += claims.mapValues { (_, value) -> value.text() ?: value.toString() }
        }
        unknown("ro-by-value", "url_request_by_value") {
            url -= "request_uri"
            url["request"] = sign(ByteArray(0))
        }
        // M-crit.
        unknown("ADD-ro-crit", "ro_crit") { setHeader("crit", arr("x")) }
        // M-lastwins.
        unknown("ADD-ro-header-dup", "ro_json") { headerText = { it.toString().dropLast(1) + ""","alg":"none"}""" } }
        unknown("dq-duplicate-member", "ro_json") {
            claimsText = { it.toString().replaceFirst(""""credentials":[""", """"credentials":[],"credentials":[""") }
        }
        // M-jwe.
        unknown("ADD-ro-jwe", "ro_encrypted") { wire = { "$it.AAAA.AAAA" } }
        // M-compact.
        unknown("ro-two-parts", "ro_not_compact") { wire = { it.substringBeforeLast('.') } }
        unknown("ro-signature-padded", "ro_not_compact") { wire = { "$it==" } }
    }

    private fun clientId() {
        // M-hash-off.
        unknown("ci-hash-other-cert", "ci_hash") { clientId("x509_hash:${x509Hash(otherLeaf())}") }
        // M-hash-any.
        unknown("ci-hash-of-issuer-cert", "ci_hash", twin = "c-chain") {
            identity(Pki.leafByIntermediate, Pki.intermediate)
            clientId("x509_hash:${x509Hash(Pki.intermediate)}")
        }
        // M-hash-lenient.
        unknown("ci-hash-hex", "ci_hash") { clientId("x509_hash:" + HexFormat.of().formatHex(sha256(Pki.leaf.encoded))) }
        // M-eq-off.
        unknown("ci-url-object-differ", "ci_mismatch") { url["client_id"] = "x509_hash:${x509Hash(otherLeaf())}" }
        // M-url-absent.
        unknown("ci-url-missing", "url_client_id_missing") { url -= "client_id" }
        // M-object-from-url.
        unknown("ci-object-missing", "ci_object_missing") { remove("client_id") }
        // M-prefix-default.
        unknown("ci-url-prefix-dropped", "url_prefix") { url["client_id"] = x509Hash(Pki.leaf) }
        unknown("ci-no-prefix", "url_prefix") { clientId(x509Hash(Pki.leaf)) }
        // M-prefix-set.
        for ((name, id) in listOf(
            "x509-san-dns" to "x509_san_dns:$VERIFIER_HOST",
            "did" to "decentralized_identifier:did:example:123",
            "verifier-attestation" to "verifier_attestation:verifier.example",
            "openid-federation" to "openid_federation:https://verifier.example",
            "redirect-uri" to "redirect_uri:https://$VERIFIER_HOST/post",
            "origin" to "origin:https://$VERIFIER_HOST",
            "unknown" to "x509_hash2:${x509Hash(Pki.leaf)}",
            // M-prefix-case.
            "case" to "X509_HASH:${x509Hash(Pki.leaf)}",
        )) unknown("ci-prefix-$name", "url_prefix", template = if (name == "x509-san-dns") waltid else eudi) { clientId(id) }
    }

    private fun claims() {
        // M-ru-default.
        refused("ru-missing", "ru_missing", answer = null, host = null) { remove("response_uri") }
        // M-ignore-redirect.
        val redirect = "https://$VERIFIER_HOST/return"
        refused("ru-with-redirect-uri", "ru_redirect_uri", "invalid_request") { set("redirect_uri", redirect) }
        // M-quiet: the clause's own code leaves under quiet-error.
        refused("ru-with-redirect-uri-quiet", "ru_redirect_uri") {
            set("redirect_uri", redirect)
            policy = Policy(clauseErrors = false)
        }
        // M-scheme-prefix, M-resolve-relative, M-lexical-off.
        refused("ru-http", "ru_not_https", answer = null, host = null) { set("response_uri", "http://$VERIFIER_HOST/post") }
        refused("ru-not-absolute", "ru_not_absolute", answer = null, host = null) { set("response_uri", "/post") }
        refused("ru-loopback", "ru_address", answer = null, host = null) { set("response_uri", "https://127.0.0.1/post") }
        // M-host-rule-ignored, M-host-rule-default-on.
        refused("ru-host-not-in-leaf", "ru_host", answer = null, twin = "av-response-host-other", host = "other.test.example") {
            set("response_uri", "https://other.test.example/post")
            policy = Policy(responseHostRule = true)
        }
        shows("av-response-host-other", twin = "ru-host-not-in-leaf", shown = { host = "other.test.example" }) {
            set("response_uri", "https://other.test.example/post")
        }
        shows("av-response-host-same", twin = "ru-host-not-in-leaf") { policy = Policy(responseHostRule = true) }
        // M-mode-set, M-mode-off.
        for ((name, mode) in listOf(
            "direct-post" to "direct_post", "fragment" to "fragment", "query" to "query", "dcapi-in-redirect" to "dc_api.jwt",
            "unknown" to "direct_post.jwe",
        )) refused("rm-$name", "rm_response_mode", answer = null) { set("response_mode", mode) }
        refused("rm-missing", "rm_response_mode", answer = null) { remove("response_mode") }
        // M-nonce-off, M-nonce-charset, M-nonce-bound.
        malformed("ns-nonce-missing", "ns_nonce") { remove("nonce") }
        for ((name, nonce) in listOf("empty" to "", "not-string" to 42, "charset" to "a b+c", "charset-oversize" to " ".repeat(1025))) {
            malformed("ns-nonce-$name", "ns_nonce") { set("nonce", nonce) }
        }
        // M-bound-word: no clause has our limit, so its refusal has no clause's word.
        refused("ns-nonce-oversize", "ns_bound", twin = "av-opaque-at-bound") { set("nonce", "a".repeat(1025)) }
        // M-state-charset, M-state-bound.
        malformed("ns-state-charset", "ns_state") { set("state", "a b\"c") }
        refused("ns-state-oversize", "ns_bound", twin = "av-opaque-at-bound") { set("state", "a".repeat(1025)) }
        shows("av-opaque-at-bound", twin = "ns-state-oversize") {
            set("state", "~".repeat(1024))
            set("nonce", "a.-_".repeat(256))
        }
        // M-state-required: state is required of every request.
        shows("av-state-absent", twin = "ns-state-charset") { remove("state") }
        // M-state-required-off.
        val unbound = "$QUERY/require_cryptographic_holder_binding"
        malformed("ns-state-missing-unbound", "ns_state_required", twin = "av-unbound-with-state", on = listOf(W1)) {
            set(unbound, false)
            remove("state")
        }
        shows("av-unbound-with-state", twin = "ns-state-missing-unbound", on = listOf(W1)) { set(unbound, false) }
        // M-unbound-first-only: only the first query is asked whether it wants holder binding.
        malformed("ns-state-missing-second-unbound", "ns_state_required", twin = "av-unbound-with-state", on = listOf(W1)) {
            val first = claims.at(QUERY) as JsonObject
            set("dcql_query/credentials/1", first.with("id", "other").with("require_cryptographic_holder_binding", false))
            remove("state")
        }
        // M-td-ignored.
        val data = obj("type" to "org.example.unknown", "credential_ids" to arr("person")).toString().encodeToByteArray()
        refused("td-unknown-type", "td_present", "invalid_transaction_data") { set("transaction_data", arr(data.toBase64Url())) }
        refused("td-malformed", "td_present", "invalid_transaction_data") { set("transaction_data", arr("%%%")) }
        refused("td-quiet", "td_present") {
            set("transaction_data", arr("%%%"))
            policy = Policy(clauseErrors = false)
        }
        // M-rt-off.
        refused("rt-other", "rt_response_type") { set("response_type", "vp_token id_token") }
        malformed("rt-missing", "rt_missing") { remove("response_type") }
        malformed("rt-not-string", "rt_missing") { set("response_type", 42) }
        // M-error-gate-unevaluated. The mode is judged after response_type and still decides whether an error leaves.
        refused("rt-other-and-mode-direct-post", "rt_response_type", answer = null) {
            set("response_type", "code")
            set("response_mode", "direct_post")
        }
        refused("rt-other-and-no-key", "rt_response_type", answer = null) {
            set("response_type", "code")
            remove("$METADATA/jwks")
        }
        // rg-answer-state-low.
        refused("rt-other-and-state-at-bound", "rt_response_type", twin = "av-opaque-at-bound") {
            set("response_type", "code")
            set("state", "~".repeat(1024))
        }
        // M-aud-off.
        refused("ro-aud-other", "ro_aud") { set("aud", "https://wallet.test.example") }
        shows("av-aud-absent", twin = "ro-aud-other") { remove("aud") }
        shows("av-aud-array", twin = "ro-aud-other") {
            set("aud", arr("https://wallet.test.example", "https://self-issued.me/v2"))
        }
        // M-aud-nonstring.
        refused("ro-aud-array-number", "ro_aud", twin = "av-aud-array") { set("aud", arr("https://self-issued.me/v2", 1)) }
        // M-exp-leeway, M-nbf-off, M-iat-off, M-iat-hour, M-iat-strict. The clock stands at T0, and each
        // time is one second to either side of its limit.
        refused("ro-exp-past", "ro_time", twin = "av-times") { set("exp", T0.epochSecond) }
        refused("ro-nbf-future", "ro_time", twin = "av-times") { set("nbf", T0.epochSecond + 1) }
        refused("ro-iat-future", "ro_time", twin = "av-times") { set("iat", T0.epochSecond + 301) }
        shows("av-times", twin = "ro-exp-past") {
            set("exp", T0.epochSecond + 1)
            set("nbf", T0.epochSecond)
            set("iat", T0.epochSecond + 300)
        }
        // M-host-gate-unevaluated. The host is judged after the times and still decides whether an error leaves.
        refused("ro-exp-past-and-host-not-in-leaf", "ro_time", answer = null, twin = "av-response-host-other", host = "other.test.example") {
            set("exp", T0.epochSecond)
            set("response_uri", "https://other.test.example/post")
            policy = Policy(responseHostRule = true)
        }
        refused("ro-exp-past-host-rule", "ro_time", twin = "av-response-host-same") {
            set("exp", T0.epochSecond)
            policy = Policy(responseHostRule = true)
        }
        refused("ro-exp-past-host-other", "ro_time", twin = "av-response-host-other", host = "other.test.example") {
            set("exp", T0.epochSecond)
            set("response_uri", "https://other.test.example/post")
        }
        // M-nested-off.
        refused("rf-nested-uri", "ro_nested_request") { set("request_uri", "https://$VERIFIER_HOST/next") }
        refused("rf-nested-request", "ro_nested_request") { set("request", "a.b.c") }
        // M-formats-required, M-strict-ignored.
        shows("av-formats-absent", twin = "vf-missing-strict") { remove("$METADATA/vp_formats_supported") }
        refused("vf-missing-strict", "vf_missing", twin = "av-formats-absent") {
            remove("$METADATA/vp_formats_supported")
            policy = Policy(strictVerifierRules = true)
        }
    }

    // M-dq-*: the check a row names is removed.
    private fun query() {
        malformed("dq-missing", "dq_missing") { remove("dcql_query") }
        // M-scope-word: whether a scope value names a query is a fact about this wallet.
        refused("dq-and-scope", "dq_and_scope") { set("scope", "identity") }
        refused("dq-scope-only", "dq_scope") {
            remove("dcql_query")
            set("scope", "identity")
        }
        // M-unknown-refused: a wallet ignores a parameter OpenID4VP 1.0 does not have (section 5).
        shows("av-presentation-definition", twin = "dq-presentation-definition") {
            set("presentation_definition", obj("id" to "one"))
        }
        malformed("dq-presentation-definition", "dq_missing", twin = "av-presentation-definition") {
            remove("dcql_query")
            set("presentation_definition", obj("id" to "one"))
        }
        malformed("dq-credentials-empty", "dq_credentials") { set("dcql_query/credentials", arr()) }
        malformed("dq-id-duplicate", "dq_id") { set("dcql_query/credentials/1", claims.at(QUERY)) }
        malformed("dq-id-charset", "dq_id") { set("$QUERY/id", "a b") }
        malformed("dq-meta-missing", "dq_meta") { remove("$QUERY/meta") }
        malformed("dq-vct-values-missing", "dq_meta", on = listOf(W1)) { remove("$QUERY/meta/vct_values") }
        malformed("dq-doctype-missing", "dq_meta", on = listOf(W2)) { remove("$QUERY/meta/doctype_value") }
        malformed("dq-mdoc-path-three", "dq_path", on = listOf(W2)) {
            set("$QUERY/claims/0/path", arr(MDL_NAMESPACE, "family_name", "x"))
        }
        malformed("dq-path-empty", "dq_path") { set("$QUERY/claims/0/path", arr()) }
        malformed("dq-values-empty", "dq_values") { set("$QUERY/claims/0/values", arr()) }
        malformed("dq-claim-sets-no-claims", "dq_claim_sets", twin = "av-claim-sets-first") {
            claimSets(listOf("a"))
            remove("$QUERY/claims")
        }
        // M-empty-set-word: section 6.1 asks only the outer array to be non-empty.
        refused("dq-claim-set-empty", "dq_claim_set_empty", twin = "av-claim-sets-first") { w ->
            claims(claim(w, "family_name", "id" to "a"))
            claimSets(listOf("a"), emptyList())
        }
        malformed("dq-claim-id-missing", "dq_claim_id", twin = "av-claim-sets-first") { w ->
            claims(claim(w, "family_name", "id" to "a"), claim(w, "given_name"))
            claimSets(listOf("a"))
        }
        malformed("dq-set-unknown-id", "dq_set", twin = "av-optional-set") { w ->
            sets(w, "urn:example:none", listOf(id(w)) to true, listOf("nobody") to false)
        }
        refused("dq-solve-bound-sets", "dq_bound") { w ->
            set("dcql_query/credential_sets", List(9) { obj("options" to arr(arr(id(w)))) })
        }
        refused("dq-solve-bound-claim-sets", "dq_bound") { w ->
            claims(claim(w, "family_name", "id" to "a"))
            claimSets(*Array(17) { listOf("a") })
        }
    }

    private fun matching() {
        // M-format-alias.
        unmet("dq-format-old-id", on = listOf(W1)) { set("$QUERY/format", "vc+sd-jwt") }
        // M-type-off.
        unmet("dq-vct-not-held", on = listOf(W1)) { set("$QUERY/meta/vct_values", arr("urn:example:none")) }
        unmet("dq-doctype-not-held", on = listOf(W2)) { set("$QUERY/meta/doctype_value", "org.example.none") }
        // M-partial-set.
        unmet("dq-set-required-unmet", twin = "av-optional-set") { w ->
            sets(w, "urn:example:none", listOf(id(w)) to true, listOf("other") to true)
        }
        // M-empty-view.
        unmet("dq-sets-all-optional", twin = "av-optional-set") { w -> sets(w, "urn:example:none", listOf(id(w)) to false) }
        // M-partial.
        unmet("dq-claim-not-held") { w -> set("$QUERY/claims/2", claim(w, "not_held")) }
        // M-partial.
        unmet("dq-claim-sets-unsatisfiable", twin = "av-claim-sets-first") { w ->
            claims(claim(w, "family_name", "id" to "a"), claim(w, "not_held", "id" to "b"))
            claimSets(listOf("a", "b"), listOf("b"))
        }
        // M-values-off.
        unmet("dq-values-mismatch", twin = "av-values-match") { set("$QUERY/claims/0/values", arr("X")) }
        // M-aki-off, M-aki-or-ski.
        unmet("dq-authority-unmatched", twin = "av-authority-matched") { authority(Pki.verifierCa) }
        unmet("dq-authority-own-key", twin = "av-authority-matched") { w ->
            authority(if (w == W1) Pki.sdJwtSigner else Pki.documentSigner)
        }
        // M-alg-advert-off, M-mac, M-kb-alg-check-off.
        unmet("ag-kb-mldsa65-only", code = "kb_alg_unsupported", on = listOf(W1)) { formats(it, "kb-jwt_alg_values", "ML-DSA-65") }
        unmet("ag-kb-esp256-only", twin = "av-kb-alg-esp256-first", code = "kb_alg_unsupported", on = listOf(W1)) {
            formats(it, "kb-jwt_alg_values", "ESP256")
        }
        unmet("ag-issuer-alg-not-advertised", on = listOf(W1)) { formats(it, "sd-jwt_alg_values", "ES384") }
        unmet("ag-device-mldsa65-only", on = listOf(W2)) { formats(it, "deviceauth_alg_values", -49) }
        unmet("ag-device-mac-only", twin = "av-deviceauth-many", on = listOf(W2)) { formats(it, "deviceauth_alg_values", -65537) }
        unmet("ag-issuerauth-not-advertised", on = listOf(W2)) { formats(it, "issuerauth_alg_values", -35) }
    }

    private fun Exchange.authority(party: Party) =
        set("$QUERY/trusted_authorities", arr(obj("type" to "aki", "values" to arr(keyId(party)))))

    private fun responseKey() {
        fun ek(id: String, code: String, twin: String = "c", change: Exchange.(W) -> Unit) =
            refused(id, code, answer = null, twin = twin, change = change)
        val p384 = JsonObject(ecJwk(ecKeys("secp384r1"), "P-384", 48) + obj("use" to "enc", "alg" to "ECDH-ES", "kid" to "p384"))
        val rsaKey = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public as RSAPublicKey
        val rsa = obj(
            "kty" to "RSA", "n" to rsaKey.modulus.toByteArray().dropWhile { it == 0.toByte() }.toByteArray().toBase64Url(),
            "e" to rsaKey.publicExponent.toByteArray().toBase64Url(), "use" to "enc", "alg" to "RSA-OAEP-256", "kid" to "rsa",
        )
        val x25519 = obj(
            "kty" to "OKP", "crv" to "X25519", "x" to ByteArray(32) { 9 }.toBase64Url(), "use" to "enc", "alg" to "ECDH-ES",
            "kid" to "x25519",
        )
        val mlKem = obj("kty" to "AKP", "alg" to "ML-KEM-768", "pub" to ByteArray(1184) { 1 }.toBase64Url(), "use" to "enc", "kid" to "kem")
        val unknownType = obj("kty" to "XYZ", "x" to "AAAA", "use" to "enc", "alg" to "ECDH-ES", "kid" to "xyz")
        val offCurve = key(Pki.encryption, "off").with("y", ByteArray(32) { 7 }.toBase64Url())
        val second = ecKeys()

        // M-ek-off.
        ek("ek-jwks-missing", "ek_jwks") { remove("$METADATA/jwks") }
        ek("ek-metadata-missing", "ek_jwks") { remove(METADATA) }
        ek("ek-keys-empty", "ek_jwks") { keys() }
        // M-kid-optional, M-kid-unique-off, M-kid-blank.
        ek("ek-kid-missing", "ek_kid") { remove("$METADATA/jwks/keys/0/kid") }
        ek("ek-kid-duplicate", "ek_kid") { keys(key(Pki.encryption, "one"), key(second, "one")) }
        ek("ek-kid-blank", "ek_kid") { key("kid", " ") }
        // M-alg-optional.
        ek("ek-alg-missing", "ek_no_key") { remove("$METADATA/jwks/keys/0/alg") }
        // M-curve-set.
        ek("ek-rsa-only", "ek_no_key", twin = "av-unusable-keys") { keys(rsa, p384) }
        ek("ek-p384-only", "ek_no_key") { keys(p384) }
        ek("ek-x25519-only", "ek_no_key") { keys(x25519) }
        ek("ek-alg-kty-mismatch", "ek_no_key") { keys(rsa.with("alg", "ECDH-ES")) }
        ek("ag-enc-outside-ecdh", "ek_no_key") { keys(mlKem) }
        // M-oncurve-off.
        ek("ek-crv-mismatch", "ek_no_key") { keys(p384.with("crv", "P-256")) }
        ek("ek-point-off-curve", "ek_no_key", twin = "av-enc-skips-off-curve") { keys(offCurve) }
        // M-use-sig-eligible, M-private-ok.
        ek("ek-use-sig", "ek_no_key", twin = "av-enc-key-no-use") { key("use", "sig") }
        ek("ek-private-member", "ek_no_key") { key("d", ByteArray(32) { 5 }.toBase64Url()) }
        // M-private-chosen-only.
        val private = key(second, "two").with("d", ByteArray(32) { 5 }.toBase64Url())
        ek("ek-private-after-good", "ek_no_key", twin = "av-two-keys") { keys(key(Pki.encryption, "one"), private) }
        ek("ek-private-signing-key", "ek_no_key", twin = "av-jwks-signing-key") {
            keys(key(Pki.encryption, "one"), private.with("use", "sig").with("alg", "ES256"))
        }
        shows("av-two-keys", twin = "ek-private-after-good") { keys(key(Pki.encryption, "one"), key(second, "two")) }
        // M-first-ec-okp.
        shows("av-x25519-first", twin = "ek-x25519-only") { keys(x25519, key(Pki.encryption, "p256")) }
        shows("av-x25519-second", twin = "ek-x25519-only") { keys(key(Pki.encryption, "p256"), x25519) }
        // M-first-key.
        shows("av-unusable-keys", twin = "ek-rsa-only") { keys(mlKem, key(Pki.encryption, "p256"), unknownType) }
        shows("av-jwks-signing-key", twin = "ro-sig-key-from-jwks") {
            keys(key(Pki.verifier.keys, "signing", "sig", "ES256"), key(Pki.encryption, "p256"))
        }
        // M-use-required.
        val noUse = key(Pki.encryption, "p256").without("use")
        shows("av-enc-key-no-use", twin = "ek-use-sig") { keys(noUse) }
        // M-array-order.
        shows("av-enc-use-first", twin = "ek-use-sig", shown = { key = second }) { keys(noUse, key(second, "two")) }
        shows("av-no-use-before-x25519", twin = "ek-x25519-only") { keys(noUse, x25519) }
        // M-parse-not-skipped.
        shows("av-enc-skips-off-curve", twin = "ek-point-off-curve", shown = { key = second }) { keys(offCurve, key(second, "two")) }

        // M-enc-fallback, M-enc-empty-default, M-enc-a192, M-enc-absent-refused.
        val enc = "$METADATA/encrypted_response_enc_values_supported"
        ek("ek-enc-none-allowed", "ek_enc", twin = "av-enc-absent") { set(enc, arr("A128CBC-HS256")) }
        ek("ek-enc-empty", "ek_enc", twin = "av-enc-absent") { set(enc, arr()) }
        shows("av-enc-beside-a192", twin = "ek-enc-none-allowed", shown = { this.enc = "A128GCM" }) { set(enc, arr("A192GCM", "A128GCM")) }
        shows("av-enc-absent", twin = "ek-enc-absent-strict", shown = { this.enc = "A128GCM" }) { remove(enc) }
        ek("ek-enc-absent-strict", "ek_enc", twin = "av-enc-absent") {
            remove(enc)
            policy = Policy(strictVerifierRules = true)
        }
    }

    private fun fetch() {
        // M-rf-scheme, M-lexical-off.
        unknown("rf-http", "url_request_uri_scheme") { url["request_uri"] = "http://$VERIFIER_HOST/request" }
        unknown("rf-loopback", "url_request_uri_address") { url["request_uri"] = "https://127.0.0.1/request" }
        // M-follow, M-status-any, M-ctype-off, M-body-bound, M-header-bound, M-time-bound.
        unknown("rf-redirect", "fetch_redirect") {
            reply = { Exchange.served(it, 302, Exchange.REQUEST_TYPE, "Location" to "https://other.test.example/request") }
        }
        unknown("rf-http-error", "fetch_status", twin = "av-fetch-once") { reply = { Exchange.served(it, 404) } }
        unknown("rf-content-type", "fetch_content_type") { reply = { Exchange.served(it, type = "application/json") } }
        unknown("rf-oversize", "fetch_oversize") { reply = { Exchange.served(it.padEnd(64 * 1024 + 1, 'A')) } }
        unknown("rf-headers-oversize", "fetch_oversize") {
            reply = { Exchange.served(it, 200, Exchange.REQUEST_TYPE, "X-Pad" to "a".repeat(16 * 1024)) }
        }
        unknown("rf-slow", "fetch_timeout") { fetchSeconds = 11 }
        // M-method-default, M-method-case.
        unknown("rf-method-unknown", "url_request_uri_method", twin = "av-unknown-param-url") { url["request_uri_method"] = "put" }
        unknown("rf-method-case", "url_request_uri_method", twin = "c-te-sd-get") { url["request_uri_method"] = "POST" }
        // M-both-ok.
        unknown("rf-request-and-uri", "url_request_and_uri") { url["request"] = sign(ByteArray(0)) }
        // M-wn-off, M-wn-presence-only.
        unknown("rf-wallet-nonce-missing", "wn_missing") { echo = { null } }
        unknown("rf-wallet-nonce-other", "wn_mismatch") { echo = { "A".repeat(43) } }
        // M-always-post.
        shows("av-method-absent", twin = "rf-method-unknown") { url -= "request_uri_method" }
        // M-refetch.
        shows("av-fetch-once", twin = "rf-http-error") {
            reply = { if (events.size == 1) Exchange.served(it) else Exchange.served(it, 404) }
        }
    }

    private fun accepted() {
        // M-url-strict, M-claims-strict, M-dcql-strict.
        shows("av-unknown-param-url", twin = "rf-method-unknown") { url["unknown"] = "1" }
        shows("av-unknown-param", twin = "td-unknown-type") { set("unknown", obj("a" to 1)) }
        shows("av-unknown-dcql-property", twin = "dq-id-charset") { set("$QUERY/unknown", 1) }
        // M-metadata-strict, M-name-from-metadata.
        shows("av-unknown-metadata", twin = "ek-jwks-missing") {
            set("$METADATA/unknown", 1)
            set("$METADATA/client_name", "Name From Metadata")
        }
        // M-iss-checked.
        shows("av-iss-claim", twin = "ci-hash-other-cert", template = waltid) { set("iss", "https://other.test.example") }
        // M-vi-shown.
        shows("av-verifier-info-unknown", twin = "td-unknown-type") {
            set("verifier_info/1", obj("format" to "unknown", "data" to obj("name" to "Name From Verifier Info")))
        }
        // M-no-claims-all.
        shows("av-no-claims", twin = "dq-claim-not-held", shown = { claims = emptyList() }) { remove("$QUERY/claims") }
        // M-claimsets-union.
        shows("av-claim-sets-first", twin = "dq-claim-sets-unsatisfiable", shown = { claims = claims.take(1) }) { w ->
            claims(claim(w, "family_name", "id" to "a"), claim(w, "given_name", "id" to "b"))
            claimSets(listOf("a"), listOf("b"))
        }
        // M-optional-required.
        shows("av-optional-set", twin = "dq-set-required-unmet") { w ->
            sets(w, "urn:example:none", listOf(id(w)) to true, listOf("other") to false)
        }
        // M-optional-included.
        shows("av-optional-set-held", twin = "dq-set-required-unmet") { w ->
            sets(w, if (w == W1) PID_TYPE else MDL_TYPE, listOf(id(w)) to true, listOf("other") to false)
        }
        // M-values-never.
        shows("av-values-match", twin = "dq-values-mismatch") { set("$QUERY/claims/0/values", arr("X", "Mustermann")) }
        // M-aki-ski.
        shows("av-authority-matched", twin = "dq-authority-unmatched") { w ->
            authority(if (w == W1) Pki.sdJwtCa else Pki.iaca)
        }
        // M-first-alg, M-device-alg-own-order, M-kb-alg-list-order.
        shows("av-deviceauth-many", twin = "ag-device-mac-only", on = listOf(W2)) {
            formats(it, "deviceauth_alg_values", -65537, -7, -9)
        }
        shows("av-deviceauth-esp256-first", twin = "ag-device-mac-only", on = listOf(W2), shown = { holderAlg = json(-9) }) {
            formats(it, "deviceauth_alg_values", -9, -7)
        }
        shows("av-kb-alg-esp256-first", twin = "ag-kb-esp256-only", on = listOf(W1)) {
            formats(it, "kb-jwt_alg_values", "ESP256", "ES256")
        }
        // M-retain-only-true: a value that is neither true nor false is not shown as an intent to retain.
        shows("av-retain-number", twin = "dq-claim-not-held", on = listOf(W2), shown = { retained = setOf("family_name") }) {
            set("$QUERY/claims/0/intent_to_retain", 1)
        }
        // M-retain-first: of two queries for one element, the first decides what the view says.
        shows("av-retain-asked-twice", twin = "dq-claim-not-held", on = listOf(W2), shown = { retained = setOf("family_name") }) {
            set("$QUERY/claims/2", claim(it, "family_name", "intent_to_retain" to true))
        }
    }

    @TestFactory
    fun rows(): List<DynamicTest> = rows.flatMap { row ->
        row.on.map { w -> DynamicTest.dynamicTest("${row.id} $w") { row.check(w) } }
    }

    /** A refusal says something only beside a request like it that is accepted, and the other way round. */
    @Test
    fun everyRowHasATwinOfTheOtherKind() {
        val byId = rows.associateBy { it.id }
        assertEquals(rows.size, byId.size, "two rows have one id")
        for (row in rows) {
            val twin = assertNotNull(byId[row.twin], "${row.id} names no row: ${row.twin}")
            assertEquals(row.code == null, twin.code != null, "${row.id} and ${twin.id} are of one kind")
            assert(twin.on.containsAll(row.on)) { "${row.id} runs where ${twin.id} does not" }
        }
    }

    /**
     * dq-values-no-answer-before-holder. One request against three stores: the value matches, the
     * value differs, nothing is held. The verifier sees the same exchange each time. M-early-error:
     * the error is posted when the holder is asked.
     */
    @Test
    fun theStoreIsNotVisibleBeforeTheHolderActs() {
        fun events(wallet: Wallet, code: String?): List<String> {
            val exchange = Exchange(Templates.eudi(W1)).apply { set("$QUERY/claims/0/values", arr("Mustermann")) }
            if (code == null) exchange.open(wallet)
            else assertEquals(code, assertFailsWith<Stopped> { exchange.open(wallet) }.refused.code)
            return exchange.events.map { "${it.method} ${it.url} ${it.headers} ${it.body.size}" }
        }
        val other = Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS.with("family_name", "Other")) }
        val seen = listOf(events(wallet, null), events(other, "dq_not_met"), events(Wallet(), "dq_not_met"))
        assertEquals(1, seen.first().size)
        assertEquals(1, seen.toSet().size, seen.toString())
    }

    private companion object {
        const val METADATA = "client_metadata"
        const val QUERY = "dcql_query/credentials/0"
        val wallet = Wallet.full()
    }
}

/** Words of the protocol that a request carries and a refusal may name. */
private val PROTOCOL_WORDS = setOf("post", "direct_post", "ES256", "ECDH-ES", "P-256", "A128GCM")
