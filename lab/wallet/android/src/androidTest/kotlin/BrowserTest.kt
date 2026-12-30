// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Activity
import android.app.Application
import android.app.KeyguardManager
import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.net.Uri
import android.os.Bundle
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderGetCredentialRequest
import androidx.credentials.registry.provider.selectedCredentialSet
import androidx.credentials.registry.provider.selectedEntryId
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import engine.vp.Call
import engine.vp.Kind
import engine.vp.Pki
import engine.vp.Policy
import engine.vp.W
import engine.vp.flipSignature
import engine.vp.openJwe
import engine.vp.pageTranscript
import engine.vp.readMdoc
import engine.vp.readSdJwt
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.util.fromBase64Url
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Chrome asks, the phone's credential service finds the wallet, and the wallet answers: on a phone in somebody's hand, by
 * walk.sh --phone. The page is served by this test on the phone's own loopback address, and the test plays issuer and
 * verifier. The person chooses the wallet where the phone asks and unlocks. The test never sees that.
 */
@RunWith(AndroidJUnit4::class)
class BrowserTest : Walk() {
    private val heard = LinkedBlockingQueue<JsonObject>()
    private var page = ""
    private lateinit var server: ServerSocket

    /** Who started the page route, as the phone says, and for which entry. */
    private val starters = mutableListOf<String?>()
    private val asked = mutableListOf<ProviderGetCredentialRequest?>()
    private val watcher = object : Application.ActivityLifecycleCallbacks {
        override fun onActivityCreated(activity: Activity, state: Bundle?) {
            if (activity !is PageActivity) return
            starters += activity.callingPackage
            asked += PendingIntentHandler.retrieveProviderGetCredentialRequest(activity.intent)
        }
        override fun onActivityStarted(activity: Activity) = Unit
        override fun onActivityResumed(activity: Activity) = Unit
        override fun onActivityPaused(activity: Activity) = Unit
        override fun onActivityStopped(activity: Activity) = Unit
        override fun onActivitySaveInstanceState(activity: Activity, state: Bundle) = Unit
        override fun onActivityDestroyed(activity: Activity) = Unit
    }

    @Before
    fun begin() {
        assertTrue(app.getSystemService(KeyguardManager::class.java).isDeviceSecure, "the phone has a screen lock")
        app.registerActivityLifecycleCallbacks(watcher)
        server = ServerSocket(PORT, 8, InetAddress.getByName("127.0.0.1"))
        thread(isDaemon = true) { serve() }
    }

    /** The phone forgets the wallet's entries before the wallet is gone. */
    @After
    fun forget() {
        server.close()
        app.unregisterActivityLifecycleCallbacks(watcher)
        assertTrue(runBlocking { app.registry.clear() }, "the entries are taken back")
    }

    @Test
    fun anUnsignedRequestIsAnswered() = answers(Call(W.W1, Kind.UNSIGNED, ORIGIN), "localhost:$PORT", "browser-unsigned")

    @Test
    fun aSignedRequestIsAnswered() = answers(Call(W.W2, Kind.SIGNED, ORIGIN), "Test Verifier Organization", "browser-signed")

    @Test
    fun aMultiSignedRequestIsAnswered() = answers(Call(W.W1, Kind.MULTI, ORIGIN), "Test Verifier Organization", "browser-multisigned")

    /** The person lets a finger in, gets the IDs after that, and answers with the finger. */
    @Test
    fun anIdOpensToAFingerOnceThePersonChoseThat() = answers(Call(W.W2, Kind.SIGNED, ORIGIN), "Test Verifier Organization", "browser-finger", finger = true)

    /** What the page hears of a refused request and of a no must be the same. */
    @Test
    fun aRefusalAndANoAreTheSameToThePage() {
        ask(Call(W.W1, Kind.SIGNED, ORIGIN).apply { exchange.wire = ::flipSignature })
        shows("title", R.string.refused_title)
        assertNotNull(device.findObject(By.textContains("ro_signature")))
        picture("browser-refuse")
        press("close")
        val refused = back()

        ask(Call(W.W1, Kind.SIGNED, ORIGIN))
        asks("Test Verifier Organization")
        press("decline")
        val declined = back()
        say("The page heard: $refused")
        assertEquals(setOf("error", "message"), refused.keys)
        assertEquals(refused, declined)
    }

    /**
     * The phone lists the wallet to the page only while the person allows it: not before, and not after they took it back. In
     * between it does, or the test could not see the difference. This asks the phone's service itself what it still holds.
     * Each time the page has to hear a no at the end, or a page that never asked would pass for one that was shown nothing.
     */
    @Test
    fun thePhoneListsTheWalletOnlyWhileItMay() {
        for (allowed in listOf(false, true, false)) {
            open(Call(W.W1, Kind.UNSIGNED, ORIGIN), allowed = allowed, person = "Touch nothing until this test is over.")
            val listed = device.wait(Until.hasObject(By.textContains(app.getString(R.string.app_name))), 30_000) == true
            say("Allowed: $allowed. The phone lists the wallet: $listed.")
            assertEquals(allowed, listed, "the phone lists the wallet")
            if (heard.peek() == null) device.pressBack()
            val end = back()
            assertTrue("error" in end, "the page hears a no: $end")
        }
        assertEquals(0, asked.size, "nobody picked it")
    }

    /** What a page learns if no ID fits. This writes down what it saw. All it asks for is that no answer came. */
    @Test
    fun whatAPageHearsIfNothingFits() {
        for ((what, path, value) in listOf(
            Triple("a type nobody holds", "dcql_query/credentials/0/meta/vct_values/0", "urn:example:other"),
            Triple("a type held here, with a claim it lacks", "dcql_query/credentials/0/claims/0/path/0", "shoe_size"),
        )) {
            open(Call(W.W1, Kind.UNSIGNED, ORIGIN).apply { set(path, value) })
            val front = linkedSetOf<String>()
            var answer: JsonObject? = null
            val until = System.nanoTime() + 30_000_000_000
            while (answer == null && System.nanoTime() < until) {
                front += device.currentPackageName ?: "nothing"
                answer = heard.poll(200, TimeUnit.MILLISECONDS)
            }
            say("The page asked for $what. It heard: ${answer ?: "nothing in 30 seconds"}. In front meanwhile: ${front.joinToString(", ")}.")
            assertTrue(answer == null || "error" in answer, "no answer came")
            if (answer == null) {
                say("Leave what the phone shows, with Back.")
                back(PERSON)
            }
        }
    }

    // ------------------------------------------------------------------ the steps

    private fun answers(call: Call, who: String, name: String, finger: Boolean = false) {
        ask(call, finger)
        asks(who, name)
        press("share")
        say(if (finger) "Unlock with your finger." else "Unlock with the phone's PIN, pattern or password. It should offer nothing else.")
        val answer = back(PERSON)
        assertEquals(setOf("protocol", "data"), answer.keys, "$answer")
        assertEquals(call.kind.protocol, answer.getValue("protocol").jsonPrimitive.content)
        val sealed = (answer["data"] as JsonObject).getValue("response").jsonPrimitive.content
        val token = (Json.parseToJsonElement(openJwe(sealed, Pki.encryption)) as JsonObject)["vp_token"] as JsonObject
        val shown = (token.values.single() as JsonArray).single().jsonPrimitive.content
        val nonce = call.exchange.claims.getValue("nonce").jsonPrimitive.content
        if (call.w == W.W1) {
            assertEquals(setOf("Erika", "Mustermann"), readSdJwt(shown, nonce, "origin:$ORIGIN").map { it.jsonPrimitive.content }.toSet())
        } else {
            assertEquals(setOf("family_name", "given_name"), readMdoc(shown.fromBase64Url(), pageTranscript(ORIGIN, nonce)).keys)
        }
        assertEquals(listOf(Callers().service.name), starters.distinct().toList(), "the service itself started the wallet")
    }

    private fun ask(call: Call, finger: Boolean = false) {
        open(call, finger)
        assertNotNull(device.wait(Until.findObject(own("title")), PERSON), "the wallet came up")
        val handed = assertNotNull(asked.lastOrNull(), "the service handed over a request")
        fun ours(ids: List<String>) = ids.joinToString { if (it in app.registry.ids) "one of ours" else "another" }.ifEmpty { "none" }
        val set = handed.selectedCredentialSet?.credentials?.map { it.credentialId }
        say("The service names the entry. Alone: ${ours(listOfNotNull(handed.selectedEntryId))}. In a set: ${ours(set.orEmpty())}.")
        assertTrue(handed.picked.isNotEmpty(), "STOP: the service does not say which entry was picked")
        assertNotNull(app.wallet.picked(handed.picked), "STOP: the service names another entry than it was given")
    }

    /**
     * Holds the test IDs, of which the phone's service is told if that is [allowed], and has the page in Chrome ask. The one who
     * holds the phone is told to do what [person] says.
     */
    private fun open(
        call: Call,
        finger: Boolean = false,
        allowed: Boolean = true,
        person: String = "Press \"$BUTTON\", choose the Polaris Lab Wallet and go on.",
    ) {
        call.exchange.policy = Policy(localhostOrigin = true)
        app.wallet = PhoneWallet(app.registry, call.exchange.setup, call.exchange)
        if (finger) letAFingerIn()
        fill(app.wallet)
        home()
        if (app.wallet.pages != allowed) press("pages")
        switched("pages", allowed)
        assertEquals(if (allowed) 2 else 0, app.registry.ids.size, "this phone has the credential service")
        page = page(call.request())
        run.targetContext.startActivity(
            Intent(Intent.ACTION_VIEW, Uri.parse("$ORIGIN/")).setPackage(Callers().browser.name).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        )
        say("Chrome opens a page of this test. $person")
        device.wait(Until.findObject(By.pkg(Callers().browser.name).text(BUTTON)), WAIT)?.click()
    }

    /** The person turns the switch on themselves. */
    private fun letAFingerIn() {
        val strong = app.getSystemService(BiometricManager::class.java).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        assertEquals(BiometricManager.BIOMETRIC_SUCCESS, strong, "the phone knows a finger or a face")
        run.targetContext.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        started()
        say("Turn on \"${app.getString(R.string.finger)}\". The phone should ask for its PIN, pattern or password and take no finger.")
        assertNotNull(device.wait(Until.findObject(own("finger").checked(true)), PERSON), "the switch is on")
    }

    /** What the page heard, without the time it took. */
    private fun back(wait: Long = WAIT) =
        JsonObject(assertNotNull(heard.poll(wait, TimeUnit.MILLISECONDS), "the page hears back") - "after_ms")

    /** A line for the one who holds the phone. walk.sh prints it. */
    private fun say(words: String) = run.sendStatus(2, Bundle().apply { putString("say", words) })

    // ------------------------------------------------------------------ the page

    private fun page(call: String) = """
        <!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Wallet walk</title>
        <button id="ask" style="font-size:1.5rem;padding:1rem">$BUTTON</button><script>
        document.getElementById('ask').onclick = async () => {
          const start = performance.now();
          const tell = heard => fetch('/heard', { method: 'POST', body: JSON.stringify({ ...heard, after_ms: Math.round(performance.now() - start) }) });
          try {
            const answer = await navigator.credentials.get({ mediation: 'required', digital: $call });
            await tell({ protocol: answer.protocol, data: answer.data });
          } catch (e) { await tell({ error: e.name, message: e.message }); }
        };
        </script></html>
    """.trimIndent()

    private fun serve() {
        while (!server.isClosed) {
            val socket = try { server.accept() } catch (_: java.io.IOException) { return }
            socket.use {
                val input = it.getInputStream().buffered()
                val line = generateSequence { input.read().takeIf { byte -> byte >= 0 }?.toChar() }
                fun next() = line.takeWhile { c -> c != '\n' }.joinToString("").trimEnd('\r')
                val first = next()
                val headers = generateSequence(::next).takeWhile(String::isNotEmpty).toList()
                val size = headers.firstOrNull { h -> h.startsWith("content-length:", ignoreCase = true) }?.substringAfter(':')?.trim()?.toInt() ?: 0
                val body = input.readNBytes(size).decodeToString()
                val text = when {
                    first.startsWith("POST /heard ") -> "".also { heard += Json.parseToJsonElement(body) as JsonObject }
                    first.startsWith("GET / ") -> page
                    else -> ""
                }.encodeToByteArray()
                it.getOutputStream().apply {
                    write("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nContent-Length: ${text.size}\r\nConnection: close\r\n\r\n".encodeToByteArray())
                    write(text)
                    flush()
                }
            }
        }
    }

    private companion object {
        const val PORT = 8765
        const val ORIGIN = "http://localhost:$PORT"
        const val BUTTON = "Ask the wallet"
        const val PERSON = 120_000L
    }
}
