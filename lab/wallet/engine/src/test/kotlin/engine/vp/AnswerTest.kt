// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.util.fromBase64Url
import java.security.KeyPair
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith

/** From the holder's word to the one post: what is signed, sealed and sent, and what is handed on. */
class AnswerTest {
    /** A session with a request shown, and everything it says and sends. */
    private class Run(
        val exchange: Exchange = Exchange(Templates.eudi(W.W1)), val wallet: Wallet = Wallet.full(), custody: Custody = wallet.custody,
    ) {
        val events = mutableListOf<JsonObject>()
        private val session = Session(Setup(exchange.anchors, exchange.policy, { exchange.now }, { exchange.nanos }), wallet.store, custody, exchange) {
            events += it
        }
        val refusal get() = session.refusal?.code

        fun op(name: String, vararg members: Pair<String, Any?>) = runBlocking { session.handle(obj("op" to name, *members)) }
        fun code(name: String, vararg members: Pair<String, Any?>) = assertFailsWith<Refused> { op(name, *members) }.code
        val names get() = events.map { it["event"].text() }

        init {
            op("unlock")
            op("open", "url" to exchange.launchUrl())
        }

        val digest get() = events.first { it["event"] == json("view") }["digest"].text()!!
        fun grant() = op("grant", "digest" to digest)
        val posts get() = exchange.events.drop(1)

        val jwe get() = posts.single().body.decodeToString().removePrefix("response=")

        /** The plaintext of the one post, opened with the verifier's key. */
        fun opened(): String = openJwe(jwe, Pki.encryption)
    }

    // Twins of each other. M-digest-off, M-plaintext-hash: the digest is of another text.
    @Test
    fun aGrantSendsOneSealedAnswer() {
        for (w in W.entries) {
            val run = Run(Exchange(Templates.eudi(w)))
            assertEquals(emptyList(), run.posts, "before the grant")
            assertEquals(0, run.wallet.signs)
            run.grant()
            val post = run.posts.single()
            val form = Requests.response(run.exchange.claims.at("response_uri").text()!!, run.jwe)
            assertEquals(listOf(form.method, form.url, form.headers), listOf(post.method, post.url, post.headers))
            assertEquals(1, run.wallet.signs)
            assertEquals(listOf("view"), run.names)
            val hash = run.exchange.hashes.single().fromBase64Url()
            assertEquals(sha256(run.opened().encodeToByteArray()).toList(), hash.toList())
        }
    }

    // M-thumbprint-other, M-encrypt-other, M-kid-other. Each order of the two keys is the other's twin.
    @Test
    fun twoKeysOneChoice() {
        val keys = listOf("one" to Pki.encryption, "two" to ecKeys())
        for ((chosen, other) in listOf(keys, keys.reversed())) {
            val run = Run(Exchange(Templates.eudi(W.W2)).apply {
                set("client_metadata/jwks/keys", listOf(chosen, other).map { (kid, pair) ->
                    JsonObject(ecJwk(pair) + obj("use" to "enc", "alg" to "ECDH-ES", "kid" to kid))
                })
            })
            run.grant()
            assertEquals(json(chosen.first), jweHeader(run.jwe)["kid"])
            assertFails { openJwe(run.jwe, other.second) }
            val answer = Json.parseToJsonElement(openJwe(run.jwe, chosen.second)).at("vp_token/license/0").text()!!.fromBase64Url()
            val (client, nonce, uri) = listOf("client_id", "nonce", "response_uri").map { run.exchange.claims.at(it).text()!! }
            fun read(pair: KeyPair) = readMdoc(answer, sessionTranscript(client, nonce, Bstr(Thumbprint.ecP256(ecJwk(pair))), uri))
            assertEquals(setOf("family_name", "given_name"), read(chosen.second).keys)
            assertFails { read(other.second) }
        }
    }

    // M-members-ignored.
    @Test
    fun noOpNamesADestination() {
        val run = Run()
        for (member in listOf("response_uri", "state", "nonce", "bytes")) {
            assertEquals("unknown_member", run.code("grant", "digest" to run.digest, member to "x"))
        }
        assertEquals("unknown_member", run.code("deny", "response_uri" to "https://$VERIFIER_HOST/other"))
        assertEquals("bad_op", run.code("grant"))
        assertEquals(emptyList(), run.posts)
        run.grant()
        assertEquals(1, run.posts.size)
    }

    // M-grant-again, M-deny-keeps-grant, M-deny-then-grant.
    @Test
    fun oneAnswerForOneView() {
        val granted = Run().apply { grant() }
        assertEquals("grant_spent", granted.code("grant", "digest" to granted.digest))
        val wrong = Run()
        assertEquals("grant_mismatch", wrong.code("grant", "digest" to "x"))
        assertEquals(0, wrong.wallet.signs)
        assertEquals("grant_spent", granted.code("deny"))
        val denied = Run().apply { op("deny") }
        assertEquals("grant_spent", denied.code("grant", "digest" to denied.digest))
        assertEquals("grant_spent", denied.code("deny"))
        assertEquals(listOf(1, 0, 1), listOf(granted, wrong, denied).map { it.posts.size })
        assertEquals(0, denied.wallet.signs)
        assertEquals("unexpected_op", Run().code("dismiss"))
    }

    // M-deny-signs, M-deny-stateless, M-deny-plain.
    @Test
    fun aDenialSaysOnlyThat() {
        val run = Run().apply { op("deny") }
        assertEquals(obj("error" to "access_denied", "state" to run.exchange.claims.at("state")), Json.parseToJsonElement(run.opened()))
        assertEquals(0, run.wallet.signs)
        val stateless = Run(Exchange(Templates.eudi(W.W1)).apply { remove("state") }).apply { op("deny") }
        assertEquals(obj("error" to "access_denied"), Json.parseToJsonElement(stateless.opened()))
    }

    // M-unmet-word, M-unmet-stateless: the posts after a no and for a credential that is not held are alike in method,
    // address, headers, length, encryption header and content. When each is sent is not compared.
    @Test
    fun anUnmetQueryReadsLikeADenial() {
        for ((w, type, other) in listOf(
            Triple(W.W1, "vct_values", arr("urn:example:none")), Triple(W.W2, "doctype_value", json("org.example.none")),
        )) {
            val denied = Run(Exchange(Templates.eudi(w))).apply { op("deny") }
            val unmet = Run(Exchange(Templates.eudi(w)).apply { set("dcql_query/credentials/0/meta/$type", other) })
            assertEquals("dq_not_met", unmet.refusal)
            unmet.op("dismiss")
            assertEquals(denied.opened(), unmet.opened())
            val (one, two) = listOf(denied, unmet).map { run ->
                val post = run.posts.single()
                listOf(post.method, post.url, post.headers, post.body.size, jweHeader(run.jwe) - "epk")
            }
            assertEquals(one, two)
        }
    }

    // M-host-gate: the holder sees where the answer would have gone, and nothing goes there.
    @Test
    fun aHostOutsideTheCertificateIsSentNothing() {
        val run = Run(Exchange(Templates.eudi(W.W1)).apply {
            set("response_uri", "https://other.test.example/post")
            policy = Policy(responseHostRule = true)
        })
        assertEquals("ru_host", run.refusal)
        assertEquals(json("other.test.example"), run.events.single().at("view/response_host"))
        run.op("dismiss")
        assertEquals(emptyList(), run.posts)
    }

    // M-dismiss-early: the error leaves with the refusal. M-dismiss-twice, M-refusal-other-op.
    @Test
    fun aRefusalWaitsToBeDismissed() {
        val run = Run(Exchange(Templates.eudi(W.W1)).apply { set("transaction_data", arr("x")) })
        assertEquals(listOf("refused"), run.names)
        assertEquals(emptyList(), run.posts)
        for (other in listOf("unlock", "deny")) assertEquals("unexpected_op", run.code(other))
        assertEquals("unexpected_op", run.code("grant", "digest" to "x"))
        run.op("dismiss")
        assertEquals("invalid_transaction_data", Json.parseToJsonElement(run.opened()).at("error").text())
        assertEquals("unexpected_op", run.code("dismiss"))
        assertEquals(1, run.posts.size)
        assertEquals("td_present", run.refusal)
    }

    // M-time-at-grant-error: a refusal after the grant is answered with an error.
    @Test
    fun aGrantTooLateSendsNothing() {
        val exchange = Exchange(Templates.eudi(W.W1)).apply { set("exp", T0.epochSecond + 60) }
        val run = Run(exchange)
        exchange.now = T0.plusSeconds(60)
        assertEquals("ro_time_at_grant", run.code("grant", "digest" to run.digest))
        assertEquals(emptyList(), run.posts)
        assertEquals(0, run.wallet.signs)
        val slow = Run()
        slow.exchange.nanos += 121_000_000_000
        assertEquals("grant_expired", slow.code("grant", "digest" to slow.digest))
        assertEquals(emptyList(), slow.posts)
    }

    // M-second-read: the answer is selected again from the store.
    @Test
    fun theStoreIsReadOnceBeforeTheView() {
        for (act in listOf("grant", "deny")) {
            val run = Run()
            assertEquals(1, run.wallet.reads)
            // A credential that would answer as well, taken after the view was shown.
            run.wallet.addSdJwt(PID_TYPE, obj("given_name" to "Rika", "family_name" to "Muster"))
            if (act == "grant") run.grant() else run.op("deny")
            assertEquals(1, run.wallet.reads)
            if (act == "deny") continue
            val text = (Json.parseToJsonElement(run.opened()).at("vp_token/person") as JsonArray).single().text()!!
            val told = text.split('~').drop(1).dropLast(1).map { disclosed(it).second }
            assertEquals(setOf<Any?>(json("Erika"), json("Mustermann")), told.toSet())
        }
    }

    // M-inspect-off. The keys are another wallet's, so each signature is wrong and the inspector is what stops it.
    @Test
    fun aWrongAnswerIsNotSent() {
        for ((w, code) in listOf(W.W1 to "inspector_sd_jwt", W.W2 to "inspector_mdoc")) {
            val run = Run(Exchange(Templates.eudi(w)), custody = Wallet.full().custody)
            assertEquals(code, run.code("grant", "digest" to run.digest))
            assertEquals(emptyList(), run.posts)
        }
    }

    // M-seal-unread: what was sealed is not looked at. A name this long makes it larger than an answer may be.
    @Test
    fun anAnswerTooLargeIsNotSent() {
        val claims = obj("given_name" to "x".repeat(800_000), "family_name" to "Mustermann")
        val run = Run(wallet = Wallet().apply { addSdJwt(PID_TYPE, claims) })
        assertEquals("inspector_jwe", run.code("grant", "digest" to run.digest))
        assertEquals(emptyList(), run.posts)
    }

    // M-retired-unread.
    @Test
    fun aRetiredKeySendsNothing() {
        val run = Run()
        run.wallet.custody.retire("credential-1")
        assertEquals("key_retired", run.code("grant", "digest" to run.digest))
        assertEquals(emptyList(), run.posts)
    }

    // ------------------------------------------------------------------ the reply

    private fun reply(status: Int, body: String, type: String = "application/json", vararg more: Pair<String, String>): Pair<String?, Run> {
        val run = Run(Exchange(Templates.eudi(W.W1)).apply { posted = { Exchange.served(body, status, type, *more) } })
        val code = try {
            run.grant()
            null
        } catch (e: Refused) {
            e.code
        }
        assertEquals(1, run.posts.size, "sent once")
        return code to run
    }

    // M-retry, M-post-status, M-reply-type, M-reply-type-first, M-reply-size, M-reply-lenient.
    @Test
    fun theReplyIsReadOnce() {
        val redirect = """{"redirect_uri":"https://$VERIFIER_HOST/next"}"""
        for ((status, body, code) in listOf(
            Triple(200, "{}", null), Triple(200, """{"more":1}""", null), Triple(200, redirect, null),
            Triple(302, redirect, "post_status"), Triple(201, redirect, "post_status"), Triple(500, "{}", "post_status"),
            Triple(200, "", "reply_malformed"), Triple(200, "[]", "reply_malformed"), Triple(200, """{"a":1,"a":2}""", "reply_malformed"),
            Triple(200, """{"a":"${"x".repeat(16 * 1024 - 8)}"}""", null), Triple(200, """{"a":"${"x".repeat(16 * 1024 - 7)}"}""", "reply_malformed"),
        )) {
            assertEquals(code, reply(status, body).first, "$status ${body.take(60)}")
        }
        assertEquals("reply_malformed", reply(200, "{}", "text/html").first)
        assertEquals(null, reply(200, "{}", "Application/JSON; charset=utf-8").first)
        assertEquals("reply_malformed", reply(200, "{}", more = arrayOf("Content-Type" to "text/html")).first)
    }

    // M-redirect-http, M-redirect-followed, M-redirect-size, M-redirect-relative.
    @Test
    fun whereTheHolderGoesNext() {
        fun next(uri: Any?): Pair<String?, List<JsonObject>> {
            val (code, run) = reply(200, obj("redirect_uri" to uri).toString())
            return code to run.events.filter { it["event"] == json("redirect") }
        }
        val long = "https://$VERIFIER_HOST/".let { it + "a".repeat(2048 - it.length) }
        for (uri in listOf("https://$VERIFIER_HOST/cb#response_code=091535f6", "https://$VERIFIER_HOST/cb?code=1", long)) {
            assertEquals(null to listOf(obj("event" to "redirect", "uri" to uri)), next(uri))
        }
        for (uri in listOf("http://$VERIFIER_HOST/cb", "app://cb", "javascript:alert(1)")) assertEquals("redirect_not_https" to emptyList(), next(uri), uri)
        for (uri in listOf("/cb", "", "https:/cb", "https://a b/", long + "a", 1, null)) assertEquals("reply_malformed" to emptyList(), next(uri), "$uri")
    }
}
