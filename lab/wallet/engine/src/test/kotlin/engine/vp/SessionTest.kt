// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.EXIT_USAGE
import engine.Refused
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.x509.Extension
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** The session protocol: what each op needs, and what is refused before or beside a request. */
class SessionTest {
    /** A session over [exchange] and the events it emits. */
    private class Run(val exchange: Exchange = Exchange(Templates.eudi(W.W1))) {
        val events = mutableListOf<JsonObject>()
        val wallet = Wallet()
        private val session = Session(Setup(exchange.anchors), wallet.store, wallet.custody, exchange) { events += it }

        fun op(name: String, vararg members: Pair<String, Any?>) =
            runBlocking { session.handle(obj("op" to name, *members)) }

        fun open() = op("open", "url" to exchange.launchUrl())

        /** Makes a holder key: its reference and the public key. */
        fun begin(format: String, type: String): Pair<String, JsonObject> {
            op("provision-begin", "format" to format, "type" to type)
            val event = events.last()
            assertEquals(json("holder-key"), event["event"])
            return event["ref"].text()!! to event.getValue("public_jwk") as JsonObject
        }

        fun provision(format: String, type: String, issue: (JsonObject) -> String) {
            val (ref, key) = begin(format, type)
            op("provision-finish", "ref" to ref, "credential" to issue(key))
            assertEquals(obj("event" to "provisioned", "ref" to ref), events.last())
        }
    }

    private fun parse(text: String) = Json.parseToJsonElement(text)
    private fun code(act: () -> Unit) = assertFailsWith<Refused> { act() }.code

    // Twin openShowsTheView. M-lock-off: a locked wallet opens requests.
    @Test
    fun lockedFetchesNothing() {
        val run = Run()
        assertEquals("locked", code { run.open() })
        assertEquals(emptyList<HttpRequest>(), run.exchange.events)
        assertEquals(0, run.wallet.reads)
    }

    @Test
    fun openShowsTheView() {
        val run = Run()
        run.provision("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, PID_CLAIMS) }
        run.op("unlock")
        run.open()
        val event = run.events.last()
        assertEquals(setOf("event", "view", "digest"), event.keys)
        assertEquals(json("view"), event["event"])
        // The digest is over the view as it stands in the event.
        val shown = event.toString().substringAfter("\"view\":").substringBeforeLast(",\"digest\"")
        val view = shown.removePrefix("\"view\",\"view\":")
        assertContentEquals(sha256(view.encodeToByteArray()), event["digest"].text()!!.fromBase64Url())
    }

    // Mutant: the session opens a second request.
    @Test
    fun oneRequestPerSession() {
        val run = Run()
        run.provision("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, PID_CLAIMS) }
        run.op("unlock")
        run.open()
        assertEquals("unexpected_op", code { run.open() })
        assertEquals(1, run.exchange.events.size)
    }

    // M-members-ignored: an op's extra member is ignored.
    @Test
    fun opsAreStrict() {
        val run = Run()
        val begin = arrayOf<Pair<String, Any?>>("format" to "dc+sd-jwt", "type" to PID_TYPE)
        assertEquals("unknown_member", code { run.op("provision-begin", *begin, "destination" to "x") })
        assertEquals("unknown_member", code { run.op("unlock", "force" to true) })
        assertEquals("unknown_member", code { run.op("provision-finish", "ref" to "x", "credential" to "x", "alg" to "x") })
        assertEquals("unknown_member", code { run.op("open", "url" to run.exchange.launchUrl(), "response_uri" to "x") })
        assertEquals("bad_op", code { run.op("provision-begin", "format" to "dc+sd-jwt") })
        assertEquals("bad_op", code { run.op("provision-begin", "format" to 1, "type" to PID_TYPE) })
        assertEquals("unknown_op", code { run.op("sign") })
        assertEquals("unknown_op", code { runBlocking { run.op("Unlock") } })
        // Decisions have no place before a view, and the caller's answers none outside an exchange.
        assertEquals("unexpected_op", code { run.op("grant", "digest" to "x") })
        for (name in listOf("deny", "dismiss")) assertEquals("unexpected_op", code { run.op(name) })
        for (name in listOf("fetched", "posted")) assertEquals("unknown_op", code { run.op(name) })
        assertEquals(emptyList<HttpRequest>(), run.exchange.events)
    }

    // ------------------------------------------------------------------ provisioning

    // Twin openShowsTheView. M-cnf-unchecked: a credential bound to another key is taken.
    @Test
    fun aCredentialForAnotherKey() {
        for ((format, type, issue) in listOf<Triple<String, String, (JsonObject) -> String>>(
            Triple("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, PID_CLAIMS) },
            Triple("mso_mdoc", MDL_TYPE) { issueMdoc(MDL_TYPE, it, MDL_ELEMENTS) },
        )) {
            val run = Run()
            val (ref, key) = run.begin(format, type)
            fun finish(credential: String, to: String = ref) = run.op("provision-finish", "ref" to to, "credential" to credential)
            assertEquals("provision_key_mismatch", code { finish(issue(ecJwk(ecKeys()))) })
            assertEquals("provision_key_mismatch", code { finish(issue(key), "credential-9") })
            finish(issue(key))
            assertEquals("provision_key_mismatch", code { finish(issue(key)) })
        }
    }

    // Mutant: drop the check a line names. Its twin is the credential without the change.
    @Test
    fun malformedCredentials() {
        fun refused(format: String, type: String, issue: (JsonObject) -> String) {
            val run = Run()
            val (ref, key) = run.begin(format, type)
            assertEquals("provision_format", code { run.op("provision-finish", "ref" to ref, "credential" to issue(key)) })
        }
        fun sdJwt(change: (String) -> String) = refused("dc+sd-jwt", PID_TYPE) { change(issueSdJwt(PID_TYPE, it, PID_CLAIMS)) }
        fun payload(vararg members: Pair<String, Any?>) =
            refused("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, PID_CLAIMS, obj(*members)) }
        fun encoded(value: Any?) = json(value).toString().encodeToByteArray().toBase64Url()
        fun header(change: (JsonObject) -> JsonObject) = sdJwt {
            val header = parse(it.substringBefore('.').fromBase64Url().decodeToString()) as JsonObject
            "${encoded(change(header))}.${it.substringAfter('.')}"
        }
        /** A credential with [disclosures] added to it, and [plain] over their digests in its payload. */
        fun disclosing(vararg disclosures: JsonArray, plain: (List<String>) -> JsonObject) {
            val raw = disclosures.map(::encoded)
            val digests = raw.map { sha256(it.encodeToByteArray()).toBase64Url() }
            refused("dc+sd-jwt", PID_TYPE) { key ->
                issueSdJwt(PID_TYPE, key, PID_CLAIMS, plain(digests)) + raw.joinToString("") { "$it~" }
            }
        }
        fun hidden(digest: Any?) = obj("_sd" to arr(digest))

        sdJwt { it.dropLast(1) }                                   // no final tilde
        sdJwt { it.substringBefore('~') }                          // no tilde at all
        sdJwt { it.replaceFirst(".", "") }                         // two JWT parts
        sdJwt { it.replaceFirst("~", ".AAAA~") }                   // four
        header { it.with("typ", "vc+sd-jwt") }
        header { it.without("alg") }
        header { it.without("x5c") }
        header { it.with("x5c", arr("AAAA")) }
        sdJwt { "$it${encoded(arr("salt", "unknown", "x"))}~" }    // a disclosure no digest stands for
        sdJwt { it + it.split('~')[1] + "~" }                      // the same disclosure twice
        sdJwt { "$it${encoded(arr("salt"))}~" }
        sdJwt { "$it${encoded(arr("salt", 1, "x"))}~" }
        sdJwt { "${it}not base64url!~" }
        payload("_sd_alg" to "sha-512")
        payload("vct" to "urn:example:other")
        payload("a" to obj("_sd" to "text"))
        payload("a" to hidden(1))
        payload("a" to arr(obj("..." to 1)))
        payload("a" to obj("..." to "x", "b" to 1))
        refused("dc+sd-jwt", "urn:example:other") { issueSdJwt(PID_TYPE, it, PID_CLAIMS) }
        // A disclosure whose name already stands in the payload, and the two names RFC 9901 keeps.
        payload("given_name" to "Plain")
        for (name in listOf("_sd", "...")) refused("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, obj(name to "x")) }
        // The claims about the credential itself, and a member of one. M-own-claims-hidden.
        for (name in listOf("iss", "nbf", "exp", "cnf", "vct", "vct#integrity", "aka_vcts", "status")) {
            refused("dc+sd-jwt", PID_TYPE) { key ->
                val value = when (name) {
                    "cnf" -> obj("jwk" to key)
                    "vct" -> json(PID_TYPE)
                    else -> json("x")
                }
                issueSdJwt(PID_TYPE, key, PID_CLAIMS.with(name, value), whole = setOf(name))
            }
        }
        disclosing(arr("salt", "idx", 7)) { (digest) -> obj("status" to hidden(digest)) }
        // A certificate whose issuer's key identifier cannot be read. M-aki-unread.
        val unreadable = certificate(Pki.sdJwtSigner, Pki.sdJwtCa, 11) {
            signs()
            replaceExtension(Extension.authorityKeyIdentifier, false, byteArrayOf(4, 1, 1))
        }
        header { it.with("x5c", arr(derBase64(unreadable))) }
        // A digest in two places, a named disclosure in an array and an unnamed one in an object.
        disclosing(arr("salt", "n", 1)) { (digest) -> obj("a" to hidden(digest), "b" to hidden(digest)) }
        disclosing(arr("salt", "n", 1)) { (digest) -> obj("a" to arr(obj("..." to digest))) }
        disclosing(arr("salt", 1)) { (digest) -> obj("a" to hidden(digest)) }
        // Disclosures inside each other, deeper than one JSON document may go.
        val nested = mutableListOf(arr("salt", "n", 1))
        repeat(40) { nested += arr("salt", "n", hidden(sha256(encoded(nested.last()).encodeToByteArray()).toBase64Url())) }
        disclosing(*nested.toTypedArray()) { digests -> obj("a" to hidden(digests.last())) }

        // An element signed for twice.
        refused("mso_mdoc", MDL_TYPE) {
            val signed = Cbor.decode(issueMdoc(MDL_TYPE, it, MDL_ELEMENTS).fromBase64Url())
            val items = signed["nameSpaces"][MDL_NAMESPACE].asArray
            val twice = buildCborMap {
                put("nameSpaces", buildCborMap { put(MDL_NAMESPACE, buildCborArray { (items + items.first()).forEach { add(it) } }) })
                put("issuerAuth", signed["issuerAuth"])
            }
            Cbor.encode(twice).toBase64Url()
        }
        refused("mso_mdoc", MDL_TYPE) { "AAAA" }
        refused("mso_mdoc", MDL_TYPE) { "not base64url!" }
        refused("mso_mdoc", "org.example.other") { issueMdoc(MDL_TYPE, it, MDL_ELEMENTS) }
        refused("dc+sd-jwt", PID_TYPE) { issueMdoc(MDL_TYPE, it, MDL_ELEMENTS) }
        refused("mso_mdoc", MDL_TYPE) { issueSdJwt(PID_TYPE, it, PID_CLAIMS) }
        assertEquals("provision_format", code { Run().begin("jwt_vc_json", PID_TYPE) })
    }

    // Mutant: no limit on the keys a caller makes.
    @Test
    fun sixteenCredentials() {
        val run = Run()
        repeat(16) { run.begin("dc+sd-jwt", PID_TYPE) }
        assertEquals("provision_format", code { run.begin("dc+sd-jwt", PID_TYPE) })
    }

    // ------------------------------------------------------------------ the caller as transport

    private val request = HttpRequest("GET", "https://$VERIFIER_HOST/request", listOf("Accept" to "x"), byteArrayOf(1, 2))

    private fun exchange(
        vararg answers: JsonObject, act: Transport.() -> HttpReply = { fetch(request) },
    ): Pair<Result<HttpReply>, List<JsonObject>> {
        val events = mutableListOf<JsonObject>()
        val ops = answers.iterator()
        val transport = StdioTransport({ if (ops.hasNext()) ops.next() else null }) { events += it }
        return runCatching { transport.act() } to events
    }

    private val answer = obj(
        "op" to "fetched", "status" to 200, "headers" to arr(arr("Content-Type", "text/plain")), "body" to "b2s",
    )

    @Test
    fun theCallerPerformsTheExchange() {
        val (reply, events) = exchange(answer)
        assertEquals(200, reply.getOrThrow().status)
        assertEquals(listOf("Content-Type" to "text/plain"), reply.getOrThrow().headers)
        assertEquals("ok", reply.getOrThrow().body.decodeToString())
        val event = obj(
            "event" to "fetch", "method" to "GET", "url" to request.url, "headers" to arr(arr("Accept", "x")), "body" to "AQI",
        )
        assertEquals(listOf(event), events)
    }

    // M-post-hash-dropped.
    @Test
    fun theCallerPostsTheAnswer() {
        val post: Transport.() -> HttpReply = { post(request, "digest") }
        val (reply, events) = exchange(answer.with("op", "posted"), act = post)
        assertEquals("ok", reply.getOrThrow().body.decodeToString())
        val event = obj(
            "event" to "post", "method" to "GET", "url" to request.url, "headers" to arr(arr("Accept", "x")), "body" to "AQI",
            "plaintext_sha256" to "digest",
        )
        assertEquals(listOf(event), events)
        assertEquals("unexpected_op", (exchange(answer, act = post).first.exceptionOrNull() as Refused).code)
        assertEquals("post_failed", (exchange(act = post).first.exceptionOrNull() as Refused).code)
    }

    // Twin theCallerPerformsTheExchange.
    @Test
    fun theCallersAnswerIsStrict() {
        for ((code, changed) in listOf(
            "unexpected_op" to answer.with("op", "posted"),
            "unexpected_op" to obj("op" to "open", "url" to "x"),
            "unknown_member" to answer.with("url", "x"),
            "bad_op" to answer.with("status", "200"),
            "bad_op" to answer.with("status", 200.5),
            "bad_op" to answer.without("status"),
            "bad_op" to answer.with("headers", obj()),
            "bad_op" to answer.with("headers/0", arr("one")),
            "bad_op" to answer.with("headers/0", arr("a", 1)),
            "bad_op" to answer.with("body", "not base64url!"),
            "bad_op" to answer.without("body"),
        )) assertEquals(code, (exchange(changed).first.exceptionOrNull() as Refused).code, changed.toString())
        assertEquals("fetch_failed", (exchange().first.exceptionOrNull() as Refused).code)
    }

    // ------------------------------------------------------------------ the command line

    private fun run(vararg args: String, input: String = ""): Pair<Int, List<String>> {
        val printed = mutableListOf<String>()
        return runBlocking { Session.run(args.toList(), input.byteInputStream()) { printed += it } } to printed
    }

    private fun anchorFile(text: String): String =
        Files.createTempFile("anchors", ".pem").toFile().apply { writeText(text); deleteOnExit() }.absolutePath

    private val pem = "-----BEGIN CERTIFICATE-----\n${derBase64(Pki.anchor)}\n-----END CERTIFICATE-----\n"

    @Test
    fun options() {
        val anchors = "--request-anchors=${anchorFile(pem)}"
        assertEquals(0 to listOf("""{"event":"done"}"""), run(anchors))
        assertEquals(0, run(anchors, "--transport=stdio", "--policy=quiet-error,response-host-rule").first)
        for (args in listOf(
            emptyList(),
            listOf("--request-anchors="),
            listOf("--request-anchors=/nowhere/anchors.pem"),
            listOf("--request-anchors=${anchorFile("")}"),
            listOf("--request-anchors=${anchorFile("not a certificate")}"),
            listOf(anchors, anchors),
            listOf(anchors, "--unknown=1"),
            listOf(anchors, "--transport=http"),
            listOf(anchors, "--policy=unknown"),
            listOf(anchors, "--policy="),
            // Private addresses are for a lab run, and no command line names one yet.
            listOf(anchors, "--policy=lab-local-endpoints"),
        )) assertEquals(EXIT_USAGE to emptyList(), run(*args.toTypedArray()), args.toString())
    }

    @Test
    fun linesThatAreNotOps() {
        val anchors = "--request-anchors=${anchorFile(pem)}"
        for (line in listOf("text", "[]", "{", """{"op":"unlock","op":"unlock"}""", "", "a".repeat(2 * 1024 * 1024 + 1))) {
            val printed = mutableListOf<String>()
            val refused = assertFailsWith<Refused>(line.take(40)) {
                runBlocking { Session.run(listOf(anchors), "$line\n".byteInputStream()) { printed += it } }
            }
            assertEquals("bad_op", refused.code)
            assertEquals(listOf("""{"event":"refused","code":"bad_op","stage":null,"view":null}"""), printed)
        }
    }
}
