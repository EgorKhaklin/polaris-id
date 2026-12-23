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
class Viewed(val request: VerifiedRequest, val matches: List<Dcql.Match>, val view: JsonObject)

/**
 * One run of the wallet: credentials are provisioned, the holder unlocks, and one launch URL ends
 * in a view or a refusal. Each op is a JSON object with exactly the members its row names.
 */
class Session(setup: Setup, private val store: Store, transport: Transport, private val emit: (JsonObject) -> Unit) {
    private val gate = RequestGate(setup.anchors, setup.policy, transport, setup.clock, setup.nanoTime)
    private var locked = true
    private var opened = false

    suspend fun handle(op: JsonObject) {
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
                val view = open(Ops.text(op, name, "url")).view
                event("view") {
                    put("view", view)
                    put("digest", Consent.digest(view))
                }
            }
            else -> throw Refused("unknown_op", "the session has no such op")
        }
    }

    /** The request path from the URL to the view. Throws [Stopped] for a refusal of the request. */
    suspend fun open(url: String): Viewed {
        if (locked) throw Refused("locked", "the wallet is locked")
        if (opened) throw Refused("unexpected_op", "this session already opened a request")
        opened = true
        val request = gate.open(url)
        val matches = try {
            Dcql.select(request.query, store.read(), request.formats)
        } catch (e: Refused) {
            throw gate.atConsent(e, request)
        }
        return Viewed(request, matches, Consent.view(request, matches))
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
            val nextOp = { readLine(input)?.let(::parseOp) }
            val transport = when (options["--transport"] ?: "https") {
                "https" -> HttpsTransport(policy)
                "stdio" -> StdioTransport(nextOp, emit)
                else -> return usage()
            }
            val session = Session(Setup(anchors, policy), Store.create(), transport, emit)
            try {
                while (true) session.handle(nextOp() ?: break)
            } catch (e: Stopped) {
                session.report(e.refused, e)
                throw e.refused
            } catch (e: Refused) {
                session.report(e, null)
                throw e
            }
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

        /** One line without its end, read no further than the limit; null at the end of the input. */
        private fun readLine(input: InputStream): String? {
            val line = ByteArrayOutputStream()
            while (true) {
                val byte = input.read()
                if (byte == -1 && line.size() == 0) return null
                if (byte == -1 || byte == '\n'.code) return line.toString(Charsets.UTF_8)
                if (line.size() == MAX_LINE_BYTES) throw Refused("bad_op", "an op is over the size limit")
                line.write(byte)
            }
        }
    }
}
