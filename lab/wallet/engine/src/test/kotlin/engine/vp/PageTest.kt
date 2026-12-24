// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import engine.vp.Kind.MULTI
import engine.vp.Kind.SIGNED
import engine.vp.Kind.UNSIGNED
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Bstr
import org.multipaz.util.fromBase64Url
import java.nio.file.Files
import java.time.Duration
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith

/**
 * Requests a page makes through the platform (OpenID4VP 1.0 Appendix A): which are taken, who is named, what the
 * answer is bound to, and that a page learns nothing else.
 */
class PageTest {
    private class Run(
        val call: Call, val wallet: Wallet = Wallet.full(), custody: Custody = wallet.custody, picked: Set<String>? = null,
    ) {
        val events = mutableListOf<JsonObject>()
        val session = Session(call.exchange.setup, wallet.store, custody, call.exchange, picked) { events += it }
        val names get() = events.map { it["event"].text() }

        /** What the page hears. A view and a refusal are for the holder. */
        val heard get() = events.filter { it["event"].text() !in setOf("view", "refused") }
        val refusal get() = session.refusal?.code

        fun op(name: String, vararg members: Pair<String, Any?>) = runBlocking { session.handle(obj("op" to name, *members)) }
        fun code(name: String, vararg members: Pair<String, Any?>) = assertFailsWith<Refused> { op(name, *members) }.code

        init {
            op("unlock")
            op("open-for-page", "origin" to call.origin, "request" to call.request())
        }

        val view get() = events.first()["view"]
        val digest get() = events.first()["digest"].text()!!
        fun grant() = op("grant", "digest" to digest)

        /** The text that was sealed, opened with the verifier's key. */
        fun opened() = Json.parseToJsonElement(openJwe(events.last().at("data/response").text()!!, Pki.encryption)) as JsonObject
    }

    private val calls get() = W.entries.flatMap { w -> Kind.entries.map { Call(w, it) } }

    /** The same calls with two things the answer must not take from the request: another page's origin, listed first, and a state. */
    private val decoys get() = calls.onEach {
        it.set("expected_origins", arr("https://other.test.example", ORIGIN))
        it.set("state", "a state")
    }

    // ------------------------------------------------------------------ the answer

    // The library's verifiers read the answer: it is bound to the page's origin, and to no other origin, client or address.
    @Test
    fun aGrantAnswersThePage() {
        for (call in calls + decoys) {
            val run = Run(call)
            assertEquals(listOf("view"), run.names)
            assertEquals(0, run.wallet.signs)
            run.grant()
            assertEquals(listOf("view", "answer"), run.names)
            val answer = run.events.last()
            assertEquals(setOf("event", "protocol", "data"), answer.keys)
            assertEquals(json(call.kind.protocol), answer["protocol"])
            assertEquals(setOf("response"), (answer["data"] as JsonObject).keys)
            assertEquals(setOf("vp_token"), run.opened().keys)
            assertEquals(1, run.wallet.signs)
            assertEquals(emptyList(), call.exchange.events, "nothing is fetched and nothing posted")

            val nonce = call.exchange.claims["nonce"].text()!!
            val client = call.exchange.claims["client_id"].text() ?: CLIENT_ID
            if (call.w == W.W1) {
                val text = run.opened().at("vp_token/person/0").text()!!
                assertEquals(setOf(json("Erika"), json("Mustermann")), readSdJwt(text, nonce, "origin:$ORIGIN").toSet())
                for (other in listOf(ORIGIN, "origin:$ORIGIN/", "origin:https://other.test.example", client)) {
                    assertFails(other) { readSdJwt(text, nonce, other) }
                }
            } else {
                val bytes = run.opened().at("vp_token/license/0").text()!!.fromBase64Url()
                assertEquals(setOf("family_name", "given_name"), readMdoc(bytes, pageTranscript(ORIGIN, nonce)).keys)
                val address = "https://$VERIFIER_HOST/post"
                for (other in listOf(
                    pageTranscript("origin:$ORIGIN", nonce), pageTranscript("https://other.test.example", nonce), pageTranscript(ORIGIN, "other"),
                    sessionTranscript(client, nonce, Bstr(Thumbprint.ecP256(ecJwk(Pki.encryption))), address),
                )) {
                    assertFails { readMdoc(bytes, other) }
                }
            }
        }
    }

    // On this route the phone lists the credentials and the holder picks there. The request reaches those and no others.
    @Test
    fun aRequestReachesOnlyWhatWasPicked() {
        val (erika, max, license) = List(3) { "credential-${it + 1}" }
        fun run(call: Call, picked: Set<String>?) = Run(call, picked = picked, wallet = Wallet().apply {
            addSdJwt(PID_TYPE, PID_CLAIMS)
            addSdJwt(PID_TYPE, PID_CLAIMS.with("given_name", "Max"))
            addMdoc(MDL_ELEMENTS)
        })
        fun person() = Call(W.W1)
        fun both() = person().apply {
            val queries = listOf(this, Call(W.W2)).map { it.exchange.claims.at("dcql_query/credentials/0") }
            set("dcql_query/credentials", JsonArray(queries))
        }
        fun JsonElement.refs() = (this as JsonArray).map { it.text() }

        // Whoever picked nothing before is offered the first that fits, with the others named beside it.
        for ((picked, shown, others) in listOf(
            Triple(null, erika, listOf(max)), Triple(setOf(erika), erika, listOf()), Triple(setOf(max), max, listOf()),
            Triple(setOf(max, license), max, listOf()), Triple(setOf(max, erika), erika, listOf(max)),
        )) {
            val run = run(person(), picked)
            val one = (run.view!!.at("credentials") as JsonArray).single()
            assertEquals(shown to others, one.at("credential").text() to one.at("others").refs(), "$picked")
            run.grant()
            val text = run.opened().at("vp_token/person/0").text()!!
            val given = if (shown == max) "Max" else "Erika"
            assertEquals(setOf(json(given), json("Mustermann")), readSdJwt(text, run.call.exchange.claims["nonce"].text()!!, "origin:$ORIGIN").toSet())
        }
        assertEquals(listOf(max, license), (run(both(), setOf(max, license)).view!!.at("credentials") as JsonArray).map { it.at("credential").text() })

        // What was picked does not answer, and nothing is taken from the rest: the holder is told, and nobody else.
        for ((call, picked) in listOf(
            person() to setOf(license), person() to setOf(), person() to setOf("credential-9"), both() to setOf(max), both() to setOf(license),
        )) {
            val run = run(call, picked)
            assertEquals("dq_not_met" to emptyList(), run.refusal to run.heard, "$picked")
        }
    }

    /** A call that ends without an answer: the code the holder is shown, or null for a no, and what was tried. */
    private class End(val name: String, val code: String?, val run: Run)

    private fun ends(w: W, kind: Kind) = buildList {
        fun end(name: String, code: String?, custody: Custody? = null, call: Call = Call(w, kind), act: Run.() -> Unit) {
            val run = if (custody == null) Run(call) else Run(call, custody = custody)
            add(End(name, code, run.apply(act)))
        }
        end("a no", null) {}
        end("a yes after two minutes", "grant_expired") { call.exchange.nanos += 121_000_000_000; grant() }
        end("a yes after two minutes by the clock", "grant_expired") { call.exchange.now += Duration.ofSeconds(121); grant() }
        if (kind != UNSIGNED) {
            end("a yes after the request's own end", "ro_time_at_grant", call = Call(w, kind).apply { set("exp", T0.epochSecond + 1) }) {
                call.exchange.now += Duration.ofSeconds(5)
                grant()
            }
        }
        end("a yes to another view", "grant_mismatch") { op("grant", "digest" to "x") }
        end("a yes for which no key signs", "key_retired", Wallet().custody) { grant() }
        // The keys are another wallet's, so the signature is wrong and the inspector is what stops it.
        end("an answer that is not right", if (w == W.W1) "inspector_sd_jwt" else "inspector_mdoc", Wallet.full().custody) { grant() }
        val meta = "dcql_query/credentials/0/meta/" + if (w == W.W1) "vct_values" else "doctype_value"
        val none = if (w == W.W1) arr("urn:example:none") else "org.example.none"
        end("nothing that fits", "dq_not_met", call = Call(w, kind).apply { set(meta, none) }) {}
        end("a request that is refused", "ns_nonce", call = Call(w, kind).apply { set("nonce", "") }) {}
        end("a request that is too long", "dc_request", call = Call(w, kind).apply { set("nonce", "\"".repeat(128 * 1024)) }) {}
    }

    /** However a call ends without an answer, the page hears the same: nothing until the holder acts, and then one `cancel`. */
    @Test
    fun aPageLearnsNothingFromANo() {
        for (w in W.entries) for (kind in Kind.entries) for (end in ends(w, kind)) {
            val name = "${end.name}, $kind, $w"
            val run = end.run
            assertEquals(end.code, run.refusal, name)
            assertEquals(end.code, run.events.last()["code"].text(), name)
            assertEquals(emptyList(), run.heard, name)
            run.op(if (end.code == null) "deny" else "dismiss")
            assertEquals(listOf(obj("event" to "cancel")), run.heard, name)
            // That was the one event, whatever is tried after it.
            assertEquals("unexpected_op", run.code("dismiss"), name)
            for (op in listOf(arrayOf<Pair<String, Any?>>("digest" to "x") to "grant", emptyArray<Pair<String, Any?>>() to "deny")) {
                assertEquals(if (end.code == null) "grant_spent" else "unexpected_op", run.code(op.second, *op.first), name)
            }
            assertEquals(listOf(obj("event" to "cancel")), run.heard, name)
            assertEquals(0, run.wallet.signs, name)
            assertEquals(emptyList(), run.call.exchange.events, name)
        }
    }

    /** A yes that was answered is not taken back: what is tried after it is refused, and the page hears no more. */
    @Test
    fun anAnswerIsTheLastEvent() {
        val run = Run(Call())
        run.grant()
        assertEquals("grant_spent", run.code("grant", "digest" to run.digest))
        assertEquals("grant_spent", run.code("deny"))
        assertEquals("unexpected_op", run.code("dismiss"))
        assertEquals(listOf("view", "answer"), run.names)
    }

    /** What the holder is told of a yes that was refused names who asked, as the view did. */
    @Test
    fun aRefusedGrantNamesWhoAsked() {
        for (kind in Kind.entries) {
            val run = Run(Call(kind = kind))
            run.op("grant", "digest" to "x")
            val verifier = if (kind == UNSIGNED) null else named
            val shown = obj("verifier" to verifier, "origin" to ORIGIN)
            assertEquals(obj("event" to "refused", "code" to "grant_mismatch", "stage" to "consent", "view" to shown), run.events.last())
        }
    }

    /** Over standard input a request can be longer than a line may be. The holder is told, and the page hears the same `cancel`. */
    @Test
    fun aRequestLongerThanALine() {
        val anchors = Files.createTempFile("anchors", ".pem").toFile().apply {
            writeText("-----BEGIN CERTIFICATE-----\n${derBase64(Pki.anchor)}\n-----END CERTIFICATE-----\n")
            deleteOnExit()
        }
        fun run(vararg ops: JsonObject): Pair<String, List<JsonObject>> {
            val printed = mutableListOf<JsonObject>()
            val refused = assertFailsWith<Refused> {
                runBlocking {
                    Session.run(listOf("--request-anchors=${anchors.absolutePath}"), ops.joinToString("") { "$it\n" }.byteInputStream()) {
                        printed += Json.parseToJsonElement(it) as JsonObject
                    }
                }
            }
            return refused.code to printed
        }
        val shown = obj("verifier" to null, "origin" to ORIGIN)
        val refused = obj("event" to "refused", "code" to "dc_request", "stage" to "store read", "view" to shown)
        val unlock = obj("op" to "unlock")
        val dismiss = obj("op" to "dismiss")
        for (quotes in listOf(100_000, 600_000, 3_000_000)) {
            val request = Call(kind = UNSIGNED).apply { set("nonce", "\"".repeat(quotes)) }.request()
            val open = obj("op" to "open-for-page", "origin" to ORIGIN, "request" to request)
            assertEquals("dc_request" to listOf(refused), run(unlock, open), "$quotes: nothing for the page before the holder acts")
            assertEquals("dc_request" to listOf(refused, obj("event" to "cancel")), run(unlock, open, dismiss), "$quotes")
        }
        // Any other op of that length is the caller's own mistake.
        val long = "a".repeat(2 * 1024 * 1024)
        for (op in listOf(obj("op" to "open", "url" to long), obj("op" to "open-for-page", "origin" to long, "request" to "{}"))) {
            val (code, printed) = run(unlock, op, dismiss)
            assertEquals("bad_op", code)
            assertEquals(listOf(obj("event" to "refused", "code" to "bad_op", "stage" to null, "view" to null)), printed)
        }
    }

    @Test
    fun oneRequestForOneSession() {
        val run = Run(Call())
        assertEquals("unexpected_op", run.code("open-for-page", "origin" to ORIGIN, "request" to Call().request()))
        assertEquals("unexpected_op", run.code("open", "url" to "haip-vp://authorize"))
        assertEquals("unknown_member", Run(Call()).code("open-for-page", "origin" to ORIGIN, "request" to "{}", "protocol" to "x"))
        val locked = Wallet.full()
        val session = Session(Setup(listOf(Pki.anchor)), locked.store, locked.custody, Exchange(Templates.eudi(W.W1))) {}
        assertEquals("locked", assertFailsWith<Refused> { runBlocking { session.openForPage(ORIGIN, Call().request()) } }.code)
        assertEquals(0, locked.reads)
    }

    // ------------------------------------------------------------------ who is named

    private val named = obj(
        "organization" to "Test Verifier Organization", "common_name" to "Test Verifier Service", "dns_names" to arr(VERIFIER_HOST),
    )

    // Without a signature nothing in the request may stand for a name: not its client_id, its metadata or its verifier_info.
    @Test
    fun onlyASignerIsNamed() {
        for (call in calls + decoys) {
            for ((path, value) in listOf("client_id" to CLIENT_ID, "client_metadata/client_name" to "Name From Metadata", "verifier_info" to arr())) {
                if (call.kind == UNSIGNED) call.set(path, value)
            }
            val view = Run(call).view as JsonObject
            assertEquals(setOf("verifier", "origin", "credentials"), view.keys)
            assertEquals(json(ORIGIN), view["origin"])
            assertEquals(if (call.kind == UNSIGNED) JsonNull else named, view["verifier"])
        }
    }

    /** A page that passes on a request made for another page is not the one who signed it. */
    @Test
    fun aCarriedRequestNamesNobody() {
        for (kind in listOf(SIGNED, MULTI)) {
            val carried = Run(Call(kind = kind).apply { origin = "https://other.test.example" })
            assertEquals("eo_mismatch", carried.refusal)
            assertEquals(obj("verifier" to null, "origin" to "https://other.test.example"), carried.view)
            val own = Run(Call(kind = kind).apply { set("transaction_data", arr("x")) })
            assertEquals("td_present", own.refusal)
            assertEquals(obj("verifier" to named, "origin" to ORIGIN), own.view)
        }
        val unmet = Run(Call().apply { set("dcql_query/credentials/0/meta/vct_values", arr("urn:example:none")) })
        assertEquals(obj("verifier" to named, "origin" to ORIGIN), unmet.view)
    }

    // ------------------------------------------------------------------ several signatures

    private val stranger = Party("CN=Well Known Bank, O=Well Known Bank")
    private val strangerCa = Party("CN=Stranger CA")
    private val second = Party("CN=Second Service, O=Second Organization")

    private val byStranger: Exchange.() -> Unit = { identity(Pki.leafFor(stranger, strangerCa), keys = stranger.keys) }
    private val bySecond: Exchange.() -> Unit = { identity(Pki.leafFor(second), keys = second.keys) }
    private val broken: Exchange.() -> Unit = { wire = ::flipSignature }
    private val otherPrefix: Exchange.() -> Unit = { claims = claims.with("client_id", "x509_san_dns:$VERIFIER_HOST") }

    /** The first signature that passes every check counts, whatever stands beside it. */
    @Test
    fun theFirstTrustedSignatureCounts() {
        fun signedBy(vararg signers: Exchange.() -> Unit) = Run(Call(kind = MULTI).apply { this.signers = signers.toList() })
        for (other in listOf(byStranger, broken, otherPrefix)) {
            for (order in listOf(arrayOf(other, bySecond), arrayOf(bySecond, other))) {
                val run = signedBy(*order)
                assertEquals(null, run.refusal)
                assertEquals(json("Second Organization"), run.view!!.at("verifier/organization"))
                run.grant()
                assertEquals(setOf("vp_token"), run.opened().keys)
            }
        }
        assertEquals(named, signedBy({}, bySecond).view!!.at("verifier"))
        for ((signer, code) in listOf(byStranger to "ro_chain", broken to "ro_signature", otherPrefix to "ci_prefix")) {
            val alone = signedBy(signer)
            assertEquals(code, alone.refusal)
            assertEquals(obj("verifier" to null, "origin" to ORIGIN), alone.view)
        }
        // With none to trust, the first says why.
        assertEquals("ro_signature", signedBy(broken, byStranger).refusal)
        assertEquals("ro_chain", signedBy(byStranger, broken).refusal)
    }

    // ------------------------------------------------------------------ the rules, one change at a time

    private fun outcome(call: Call) = Run(call).refusal

    private fun rows(kinds: List<Kind>, vararg rows: Triple<String, String?, Call.() -> Unit>) {
        for (kind in kinds) for (w in W.entries) for ((name, code, change) in rows) {
            assertEquals(code, outcome(Call(w, kind).apply(change)), "$name, $kind, $w")
        }
    }

    private fun row(name: String, code: String?, change: Call.() -> Unit) = Triple(name, code, change)

    @Test
    fun everyRequest() = rows(
        Kind.entries,
        row("as it is", null) {},
        // Appendix A.2 has a wallet ignore what it does not list.
        row("state", null) { set("state", "a state") },
        row("scope beside the query", null) { set("scope", "x") },
        row("an address", null) { set("response_uri", "http://127.0.0.1/") },
        row("a redirect", null) { set("redirect_uri", "https://other.test.example/cb") },
        row("an unknown member", null) { set("more", 1) },
        row("no response type", "rt_missing") { remove("response_type") },
        row("another response type", "rt_response_type") { set("response_type", "vp_token id_token") },
        row("no response mode", "rm_response_mode") { remove("response_mode") },
        row("an unsealed answer", "rm_response_mode") { set("response_mode", "dc_api") },
        row("an answer to an address", "rm_response_mode") { set("response_mode", "direct_post.jwt") },
        row("no nonce", "ns_nonce") { remove("nonce") },
        row("a nonce with a space", "ns_nonce") { set("nonce", "a b") },
        row("the longest nonce", null) { set("nonce", "n".repeat(1024)) },
        row("a longer nonce", "ns_bound") { set("nonce", "n".repeat(1025)) },
        row("transaction data", "td_present") { set("transaction_data", arr("x")) },
        row("no query", "dq_missing") { remove("dcql_query") },
        row("a scope for a query", "dq_missing") { remove("dcql_query"); set("scope", "x") },
        row("a query without credentials", "dq_credentials") { set("dcql_query/credentials", arr()) },
        row("no key", "ek_jwks") { remove("client_metadata/jwks") },
        row("no metadata", "ek_jwks") { remove("client_metadata") },
        row("formats left out", null) { remove("client_metadata/vp_formats_supported") },
        row("formats left out, and asked for", "vf_missing") {
            remove("client_metadata/vp_formats_supported")
            exchange.policy = Policy(strictVerifierRules = true)
        },
    )

    /** An unsigned request has no client, no origins of its own and no times (Appendix A.2 and A.3.1). */
    @Test
    fun anUnsignedRequest() = rows(
        listOf(UNSIGNED),
        row("a client", null) { set("client_id", "x509_hash:${"A".repeat(43)}") },
        row("a client of another kind", null) { set("client_id", "origin:https://other.test.example") },
        row("other origins", null) { set("expected_origins", arr("https://other.test.example")) },
        row("a time gone by", null) { set("exp", T0.epochSecond - 60) },
        row("another audience", null) { set("aud", "x") },
        row("a signed request inside", "dc_shape") { set("request", "x.y.z") },
    )

    @Test
    fun aSignedRequest() = rows(
        listOf(SIGNED, MULTI),
        row("a broken signature", "ro_signature") { exchange.wire = ::flipSignature },
        row("no type", "ro_typ") { exchange.header = JsonObject(exchange.header - "typ") },
        row("another type", "ro_typ") { exchange.setHeader("typ", "JWT") },
        row("a critical name", "ro_crit") { exchange.setHeader("crit", arr("x")) },
        row("another algorithm", "ro_alg") { exchange.setHeader("alg", "ES384") },
        row("no certificate", "ro_x5c") { exchange.header = JsonObject(exchange.header - "x5c") },
        row("no anchor", "ro_chain") { exchange.anchors = emptyList() },
        row("the anchor in the chain", "ro_anchor_in_x5c") { exchange.setHeader("x5c", listOf(Pki.leaf, Pki.anchor).map(::derBase64)) },
        row("another certificate's hash", "ci_hash") { exchange.clientId("x509_hash:${x509Hash(Pki.anchor)}") },
        row("a client by name", "ci_prefix") { exchange.clientId("x509_san_dns:$VERIFIER_HOST") },
        row("the platform's prefix", "ci_prefix") { exchange.clientId("origin:$ORIGIN") },
        row("the bare hash", "ci_prefix") { exchange.clientId(x509Hash(Pki.leaf)) },
        row("no client", "ci_object_missing") { remove("client_id") },
        row("origins missing", "eo_missing") { remove("expected_origins") },
        row("no origin", "eo_missing") { set("expected_origins", arr()) },
        row("an origin that is no list", "eo_missing") { set("expected_origins", ORIGIN) },
        row("a number for an origin", "eo_missing") { set("expected_origins", arr(ORIGIN, 1)) },
        row("one of two origins", null) { set("expected_origins", arr("https://other.test.example", ORIGIN)) },
        row("another origin", "eo_mismatch") { set("expected_origins", arr("https://other.test.example")) },
        row("a slash more", "eo_mismatch") { set("expected_origins", arr("$ORIGIN/")) },
        row("a port more", "eo_mismatch") { set("expected_origins", arr("$ORIGIN:443")) },
        row("a capital letter", "eo_mismatch") { set("expected_origins", arr("https://Verifier.test.example")) },
        row("the start of the origin", "eo_mismatch") { set("expected_origins", arr("https://verifier.test")) },
        row("a time gone by", "ro_time") { set("exp", T0.epochSecond) },
        row("another audience", "ro_aud") { set("aud", "https://other.test.example") },
        row("a request inside", "ro_nested_request") { set("request", "x") },
    )

    @Test
    fun aMultiSignedRequest() {
        val four = List(4) { byStranger }.drop(1)
        rows(
            listOf(MULTI),
            row("a client in the payload", "ci_place") { payload = { JsonObject(it - "verifier_info") } },
            row("verifier_info in the payload", "ci_place") { payload = { JsonObject(it - "client_id") } },
            row("a client in the open header", "ci_object_missing") {
                remove("client_id")
                entry = { JsonObject(it + ("header" to obj("client_id" to CLIENT_ID))) }
            },
            row("the last of four", null) { signers = four + { } },
            row("the last of five", "dc_signatures") { signers = four + byStranger + { } },
            row("none", "dc_signatures") { signers = emptyList() },
            row("an entry without its header", "dc_shape") { entry = { JsonObject(it - "protected") } },
            row("an entry without its signature", "dc_shape") { entry = { JsonObject(it - "signature") } },
            row("a part more in the header", "ro_not_compact") { entry = { it.with("protected", it["protected"].text() + ".x") } },
            row("no payload", "dc_shape") { data = { json(it).let { made -> (made as JsonObject).without("request/payload") } } },
            row("a compact form", "dc_shape") { data = { obj("request" to "x.y.z") } },
        )
    }

    @Test
    fun theCallItself() {
        rows(
            Kind.entries,
            row("no JSON", "dc_request") { text = { it.dropLast(1) } },
            row("a name twice", "dc_request") { text = { """{"requests":[],${it.drop(1)}""" } },
            row("over the limit", "dc_request") { text = { it.dropLast(1) + ""","x":"${"x".repeat(128 * 1024)}"}""" } },
            row("no list", "dc_request") { requests = { it } },
            row("a request that is no object", "dc_request") { requests = { arr("x", it) } },
            row("data that is text", "dc_request") { data = { it.toString() } },
            row("none", "dc_protocol") { requests = { arr() } },
            row("another protocol", "dc_protocol") { requests = { arr(it.with("protocol", "openid4vp")) } },
            row("the next version", "dc_protocol") { requests = { arr(it.with("protocol", "openid4vp-v2-signed")) } },
            row("another protocol first", null) { requests = { arr(obj("protocol" to "org-iso-mdoc", "data" to obj()), it) } },
        )
        rows(listOf(SIGNED), row("the object form", "dc_shape") { data = { obj("request" to obj("payload" to "x", "signatures" to arr())) } })
        rows(listOf(SIGNED, MULTI), row("no request", "dc_shape") { data = { obj() } })
    }

    /** Never from a request that failed to one that asks for less. */
    @Test
    fun aRefusedRequestIsTheLast() {
        fun entry(call: Call) = Json.parseToJsonElement(call.request()).at("requests/0")
        val unsigned = entry(Call(kind = UNSIGNED))
        for (kind in listOf(SIGNED, MULTI)) {
            val bad = Call(kind = kind).apply { exchange.wire = ::flipSignature }
            assertEquals("ro_signature", outcome(bad.apply { requests = { arr(it, unsigned) } }))
            val good = Run(Call(kind = kind).apply { requests = { arr(it, unsigned) } })
            assertEquals(named, good.view!!.at("verifier"))
            val first = Run(Call(kind = kind).apply { requests = { arr(unsigned, it) } })
            assertEquals(JsonNull, first.view!!.at("verifier"))
        }
    }

    /** The platform's word for the caller is taken only as a web origin in its one spelling. */
    @Test
    fun theCaller() {
        for (origin in listOf("https://a.example", "https://a.example:8443", "https://xn--bcher-kva.example", "https://192.0.2.1")) {
            assertEquals(null, outcome(Call(kind = UNSIGNED).apply { this.origin = origin }), origin)
        }
        for (origin in listOf(
            "", "null", "a.example", "http://a.example", "https://", "https://a.example/", "https://a.example:443", "https://a.example:0",
            "https://a.example:70000", "https://A.example", "HTTPS://a.example", "https://user@a.example", "https://a.example?x", "https://a.example#x",
            "https://a.example:", "https://b\u00fccher.example", " https://a.example", "android:apk-key-hash:AAAA", "origin:https://a.example",
            "http://localhost:8765",
        )) {
            val run = Run(Call(kind = UNSIGNED).apply { this.origin = origin })
            assertEquals("dc_origin", run.refusal, origin)
            assertEquals(JsonNull, run.view, "nobody can be named")
        }
        for ((origin, code) in listOf(
            "http://localhost:8765" to null, "http://localhost" to "dc_origin", "http://localhost:8765/" to "dc_origin",
            "http://other.localhost:8765" to "dc_origin", "http://127.0.0.1:8765" to "dc_origin",
        )) {
            assertEquals(code, outcome(Call(kind = UNSIGNED).apply { this.origin = origin; exchange.policy = Policy(localhostOrigin = true) }), origin)
        }
    }
}
