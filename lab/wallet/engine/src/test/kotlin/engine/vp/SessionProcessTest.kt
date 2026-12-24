// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.EXIT_REFUSED
import engine.property
import engine.vp.W.W1
import engine.vp.W.W2
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.multipaz.cbor.Tstr
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

/**
 * Whole sessions in an engine JVM of their own, over stdio, with the library's debug switch on in
 * the environment. Slice 1's NothingAtRestTest explains the two directories.
 */
class SessionProcessTest {
    private class Result(val exit: Int, val stdout: List<String>, val stderr: String, val home: File, val tmp: File) {
        val events = stdout.map { Json.parseToJsonElement(it) as JsonObject }
    }

    /** One credential for [w], unlocked, the exchange's request opened, and what is shown answered with [act]. */
    private fun session(w: W, exchange: Exchange, act: String): Result {
        val dirs = Files.createTempDirectory("engine-session").toFile()
        val (home, tmp, streams) = listOf("home", "tmp", "streams").map { File(dirs, it).apply { mkdir() } }
        val anchors = File(streams, "anchors.pem")
        anchors.writeText("-----BEGIN CERTIFICATE-----\n${derBase64(Pki.anchor)}\n-----END CERTIFICATE-----\n")
        val stderr = File(streams, "stderr")
        val process = ProcessBuilder(
            property("engine.java"), "-Duser.home=${home.absolutePath}", "-Djava.io.tmpdir=${tmp.absolutePath}",
            "-XX:-UsePerfData", "-cp", property("engine.classpath"), "engine.MainKt",
            "session", "--transport=stdio", "--request-anchors=${anchors.absolutePath}",
        ).redirectError(stderr).apply { environment()["MULTIPAZ_DEBUG"] = "1" }.start()
        // Ends a session that stops answering, so a read below cannot wait forever.
        thread(isDaemon = true) { if (!process.waitFor(60, TimeUnit.SECONDS)) process.destroyForcibly() }

        val stdout = mutableListOf<String>()
        val output = process.inputStream.bufferedReader()
        fun next(): JsonObject? = output.readLine()?.let { stdout += it; runCatching { Json.parseToJsonElement(it) as JsonObject }.getOrNull() }
        process.outputStream.bufferedWriter().use { input ->
            fun op(name: String, vararg members: Pair<String, Any?>) {
                input.write(obj("op" to name, *members).toString() + "\n")
                input.flush()
            }
            val type = if (w == W1) PID_TYPE else MDL_TYPE
            op("provision-begin", "format" to if (w == W1) "dc+sd-jwt" else "mso_mdoc", "type" to type)
            val key = assertNotNull(next(), stderr.readText())["public_jwk"] as JsonObject
            // The status is not one the library can read, which it reports in its log.
            val credential = if (w == W1) issueSdJwt(type, key, PID_CLAIMS) else {
                issueMdoc(type, key, MDL_ELEMENTS, mapOf("status" to Tstr("not a status")))
            }
            op("provision-finish", "ref" to "credential-1", "credential" to credential)
            op("unlock")
            op("open", "url" to exchange.launchUrl())
            while (true) {
                val event = next() ?: break
                fun exchanged(name: String, send: (HttpRequest) -> HttpReply) {
                    val reply = send(HttpRequest("POST", event["url"].text()!!, emptyList(), event["body"].text()!!.fromBase64Url()))
                    op(
                        name, "status" to reply.status, "headers" to reply.headers.map { arr(it.first, it.second) },
                        "body" to reply.body.toBase64Url(),
                    )
                }
                when (event["event"].text()) {
                    "fetch" -> exchanged("fetched", exchange::fetch)
                    "view", "refused" -> if (act == "grant") op(act, "digest" to event["digest"].text()) else op(act)
                    "post" -> {
                        exchanged("posted") { exchange.post(it, event["plaintext_sha256"].text()!!) }
                        break
                    }
                }
            }
        }
        while (next() != null) Unit
        return Result(process.waitFor(), stdout, stderr.readText(), home, tmp)
    }

    private fun Result.events() = events.map { it["event"].text() }

    /** What the engine may print on stderr: the two directories and the name of a refusal. */
    private fun Result.checkQuiet(vararg refusal: String) {
        val directories = listOf("user.home=${home.absolutePath}", "java.io.tmpdir=${tmp.absolutePath}")
        assertEquals(directories + refusal, stderr.lines().filter { it.isNotEmpty() })
        for (directory in listOf(home, tmp)) {
            assertEquals(emptyList(), directory.walkTopDown().filter { it != directory }.map { it.path }.toList())
        }
    }

    // M-file-log: a file is written. M-debug-left: the library's printer stays in place.
    // M-logo: the logo a verifier names is fetched for the view.
    @TestFactory
    fun aSessionToTheEnd() = listOf(W1, W2).map { w ->
        DynamicTest.dynamicTest(w.name) {
            val template = if (w == W1) Templates.eudi(w) else Templates.waltid(w)
            val exchange = Exchange(template).apply {
                set("client_metadata/logo_uri", "https://logo.test.example/logo.png")
                posted = { Exchange.served(obj("redirect_uri" to "https://$VERIFIER_HOST/done").toString(), type = "application/json") }
            }
            val run = session(w, exchange, "grant")
            assertEquals(0, run.exit, run.stderr)
            assertEquals(listOf("holder-key", "provisioned", "fetch", "view", "post", "redirect", "done"), run.events())
            assertEquals(listOf(exchange.url["request_uri"], exchange.claims.at("response_uri").text()), exchange.events.map { it.url })
            val sent = openJwe(exchange.events.last().body.decodeToString().removePrefix("response="), Pki.encryption)
            assertEquals(setOf("vp_token", "state"), (Json.parseToJsonElement(sent) as JsonObject).keys)
            run.checkQuiet()
        }
    }

    // Twin aSessionToTheEnd.
    @Test
    fun aRefusedSession() {
        val exchange = Exchange(Templates.eudi(W1)).apply { set("dcql_query/credentials/0/claims/2", obj("path" to arr("not_held"))) }
        val run = session(W1, exchange, "dismiss")
        assertEquals(EXIT_REFUSED, run.exit)
        assertEquals(listOf("holder-key", "provisioned", "fetch", "refused", "post"), run.events())
        val refused = run.events.single { it["event"] == json("refused") }
        assertEquals(setOf("event", "code", "stage", "view"), refused.keys)
        assertEquals("dq_not_met" to "consent", refused["code"].text() to refused["stage"].text())
        assertEquals(json("Test Verifier Service"), refused.at("view/verifier/common_name"))
        run.checkQuiet(run.stderr.lines().single { it.startsWith("REFUSED dq_not_met: ") })
    }

    // The witness for the two tests above: with its own printer the library writes to standard output.
    @Test
    fun theLibraryDoesPrint() {
        val out = java.io.ByteArrayOutputStream()
        val before = System.out
        System.setOut(java.io.PrintStream(out))
        try {
            org.multipaz.util.Logger.logPrinter = null
            org.multipaz.util.Logger.w("test", "a line")
        } finally {
            System.setOut(before)
        }
        assert("a line" in out.toString()) { "the library no longer logs to standard output" }
    }
}
