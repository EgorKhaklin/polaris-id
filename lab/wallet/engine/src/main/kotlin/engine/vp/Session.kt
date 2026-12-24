// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.EXIT_USAGE
import engine.Refused
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.util.Logger
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

/** What the engine is set up with. Nothing here comes from a request. */
class Setup(
    val anchors: List<X509Certificate>,
    val policy: Policy = Policy(),
    val clock: () -> Instant = Instant::now,
    val nanoTime: () -> Long = System::nanoTime,
)

/** The holder's view of one request, and what stands behind it. */
class Viewed(val request: VerifiedRequest, val matches: List<Dcql.Match>, val consented: Consented) {
    val view get() = consented.view
}

/**
 * One run of the wallet: credentials are provisioned, the holder unlocks, and one launch URL or one
 * request of the platform ends in a view or a refusal. The holder grants or denies the view, or
 * dismisses the refusal, and at most one answer leaves. A page that asked through the platform gets the
 * answer or the event `cancel`, which is the same whatever the reason: there a grant that is refused is
 * a refusal like any other. Each op is a JSON object with exactly the members its row names.
 *
 * [picked] names the credentials the holder picked before the session began. Its request reaches no other.
 */
class Session(
    private val setup: Setup, private val store: Store, private val custody: Custody, transport: Transport,
    private val picked: Set<String>? = null, private val emit: (JsonObject) -> Unit,
) {
    private val gate = RequestGate(setup.anchors, setup.policy, transport, setup.clock, setup.nanoTime)
    private val responder = Responder(transport)
    private var locked = true
    private var opened = false
    private var forPage = false

    /** The page had its one event. */
    private var told = false

    /** The view that waits for the holder and the request it is of, or the refusal that ends this run. */
    private var shown: Spent.Grant? = null
    private lateinit var request: VerifiedRequest
    private var stopped: Stopped? = null
    private var dismissed = false
    val refusal get() = stopped?.refused

    suspend fun handle(op: JsonObject) {
        if (stopped != null && (dismissed || op["op"].text() != "dismiss")) {
            throw Refused("unexpected_op", "a refusal can only be dismissed, once")
        }
        when (val name = op["op"].text()) {
            "provision-begin" -> {
                Ops.check(op, name, "format", "type")
                val (ref, key) = store.begin(Ops.text(op, name, "format"), Ops.text(op, name, "type"))
                event("holder-key") {
                    put("ref", ref)
                    put("public_jwk", key)
                }
            }
            "provision-finish" -> {
                Ops.check(op, name, "ref", "credential")
                val ref = Ops.text(op, name, "ref")
                store.finish(ref, Ops.text(op, name, "credential"))
                event("provisioned") { put("ref", ref) }
            }
            "unlock" -> {
                Ops.check(op, name)
                locked = false
            }
            "open" -> {
                Ops.check(op, name, "url")
                show { open(Ops.text(op, name, "url")) }
            }
            "open-for-page" -> {
                Ops.check(op, name, "origin", "request")
                show { openForPage(Ops.text(op, name, "origin"), Ops.text(op, name, "request")) }
            }
            "grant" -> {
                Ops.check(op, name, "digest")
                val digest = Ops.text(op, name, "digest")
                val grant = waiting()
                try {
                    answer(grant.spend(digest))
                } catch (e: Refused) {
                    // Without an event the page could tell a yes that came too late from a no.
                    if (!forPage || told) throw e
                    report(e, gate.atConsent(e, request).also { stopped = it })
                }
            }
            "deny" -> {
                Ops.check(op, name)
                val consented = waiting().deny()
                close(gate.denial(consented.to, consented.state, consented.responseKey))
            }
            "dismiss" -> {
                Ops.check(op, name)
                val refusal = stopped ?: throw Refused("unexpected_op", "there is no refusal to dismiss")
                dismissed = true
                close(refusal.answer)
            }
            else -> throw Refused("unknown_op", "the session has no such op")
        }
    }

    /** The request path from the URL to the view. Throws [Stopped] for a refusal of the request. */
    suspend fun open(url: String): Viewed = view { gate.open(url) }

    /** The same from the platform's request, which the page at [origin] made. */
    suspend fun openForPage(origin: String, request: String): Viewed {
        forPage = true
        return view { gate.openForPage(origin, request) }
    }

    private suspend fun view(read: suspend () -> VerifiedRequest): Viewed {
        if (locked) throw Refused("locked", "the wallet is locked")
        if (opened) throw Refused("unexpected_op", "this session already opened a request")
        opened = true
        try {
            request = read()
            val matches = try {
                Dcql.select(request.query, store.read(picked), request.formats)
            } catch (e: Refused) {
                throw gate.atConsent(e, request)
            }
            val viewed = Viewed(request, matches, Consented.of(request, matches))
            shown = Spent.Grant(viewed.consented, setup.clock, setup.nanoTime)
            return viewed
        } catch (e: Stopped) {
            stopped = e
            throw e
        }
    }

    private fun waiting() = shown ?: throw Refused("unexpected_op", "no view waits for the holder")

    private suspend fun show(open: suspend () -> Viewed) {
        val consented = try {
            open().consented
        } catch (e: Stopped) {
            return report(e.refused, e)
        }
        event("view") {
            put("view", consented.view)
            put("digest", consented.digest)
        }
    }

    /** Builds the answer to what was granted, reads it back, and lets it leave. */
    private suspend fun answer(spent: Spent) {
        val text = Assembler.envelope(spent, custody)
        Inspector(spent.consented, setup.clock).check(text)
        when (val to = spent.consented.to) {
            is Destination.Address -> send(text, spent.consented.responseKey, to.responseUri)
            is Destination.Page -> {
                val sealed = responder.seal(text, spent.consented.responseKey)
                tell("answer") {
                    put("protocol", to.protocol)
                    put("data", buildJsonObject { put("response", sealed) })
                }
            }
        }
    }

    /** Ends without an answer: [answer] is the error an address gets, if it may get one. */
    private suspend fun close(answer: Answer?) {
        if (forPage) tell("cancel") {} else if (answer != null) send(answer.text, answer.responseKey, answer.responseUri)
    }

    /** What the page gets, once. */
    private fun tell(name: String, members: JsonObjectBuilder.() -> Unit) {
        told = true
        event(name, members)
    }

    /** Sends [text] and hands on where the holder goes next. */
    private suspend fun send(text: String, key: ResponseKey.Chosen, responseUri: String) {
        responder.send(text, key, responseUri)?.let { event("redirect") { put("uri", it) } }
    }

    /** Reports a refusal. Every refusal ends the session. */
    private fun report(refused: Refused, stopped: Stopped?) = event("refused") {
        put("code", refused.code)
        put("stage", stopped?.stage?.label)
        put("view", stopped?.verifier?.let(Consent::refusal) ?: JsonNull)
    }

    private fun event(name: String, members: JsonObjectBuilder.() -> Unit) = emit(buildJsonObject {
        put("event", name)
        members()
    })

    companion object {
        private const val MAX_LINE_BYTES = 2 * 1024 * 1024
        private val OPTIONS = setOf("--request-anchors", "--transport", "--policy")

        /** The start of a page's request, up to the request itself. */
        private val FOR_PAGE = Regex("""\{"op":"open-for-page","origin":"[^"\\]*","request":""")

        const val USAGE = "session --request-anchors=PEMFILE [--transport=https|stdio] [--policy=NAME,...]"

        /** `engine session`: ops as JSON lines on [input], events as JSON lines through [print]. */
        suspend fun run(args: List<String>, input: InputStream, print: (String) -> Unit): Int {
            // Multipaz's printer writes to standard output, where the events go, and an environment
            // variable can turn its debug lines on. The engine prints none of its log.
            Logger.logPrinter = Logger.LogPrinter { _, _, _, _ -> }
            val options = args.associate { it.substringBefore('=') to it.substringAfter('=', "") }
            if (options.size != args.size || (options.keys - OPTIONS).isNotEmpty()) return usage()
            val policy = policy(options["--policy"]) ?: return usage()
            val anchors = anchors(options["--request-anchors"] ?: return usage()) ?: return usage()
            val emit = { event: JsonObject -> print(event.toString()) }
            val nextOp = { readOp(input) }
            val transport = when (options["--transport"] ?: "https") {
                "https" -> HttpsTransport()
                "stdio" -> StdioTransport(nextOp, emit)
                else -> return usage()
            }
            val custody = Custody.create()
            val session = Session(Setup(anchors, policy), Store(custody), custody, transport, emit = emit)
            try {
                while (true) session.handle(nextOp() ?: break)
            } catch (e: Refused) {
                session.report(e, null)
                throw e
            }
            session.refusal?.let { throw it }
            session.event("done") {}
            return 0
        }

        private fun usage(): Int {
            System.err.println("usage: engine $USAGE")
            return EXIT_USAGE
        }

        private fun policy(names: String?): Policy? {
            var policy = Policy()
            for (name in names?.split(',').orEmpty()) {
                policy = when (name) {
                    "clause-error" -> policy.copy(clauseErrors = true)
                    "quiet-error" -> policy.copy(clauseErrors = false)
                    "haip-defaults" -> policy.copy(strictVerifierRules = false)
                    "strict-verifier-rules" -> policy.copy(strictVerifierRules = true)
                    "response-host-rule" -> policy.copy(responseHostRule = true)
                    "localhost-origin" -> policy.copy(localhostOrigin = true)
                    else -> return null
                }
            }
            return policy
        }

        private fun anchors(path: String): List<X509Certificate>? = try {
            File(path).inputStream().use { CertificateFactory.getInstance("X.509").generateCertificates(it) }
                .map { it as X509Certificate }.ifEmpty { null }
        } catch (_: IOException) {
            null
        } catch (_: CertificateException) {
            null
        }

        private fun parseOp(line: String): JsonObject = try {
            StrictJson.parse(line, MAX_LINE_BYTES, Bounds.JSON_DEPTH) as? JsonObject
        } catch (_: StrictJsonException) {
            null
        } ?: throw Refused("bad_op", "an op is one JSON object on a line")

        /**
         * The op on the next line, or null at the end of the input. No more than the limit is kept of a line. How long a
         * page's request is, the page decides, so there a line over the limit is no fault of the caller's: the request is
         * left out, and what refuses every request that is too long refuses this one.
         */
        private fun readOp(input: InputStream): JsonObject? {
            val line = ByteArrayOutputStream()
            var over = false
            while (true) {
                val byte = input.read()
                if (byte == -1 && line.size() == 0) return null
                if (byte == -1 || byte == '\n'.code) break
                if (line.size() < MAX_LINE_BYTES) line.write(byte) else over = true
            }
            val text = line.toString(Charsets.UTF_8)
            if (!over) return parseOp(text)
            val start = FOR_PAGE.matchAt(text, 0) ?: throw Refused("bad_op", "an op is over the size limit")
            return parseOp(start.value + "\"\"}")
        }
    }
}
