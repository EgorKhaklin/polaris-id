// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Application
import engine.Refused
import engine.vp.Custody
import engine.vp.HttpReply
import engine.vp.HttpRequest
import engine.vp.HttpsTransport
import engine.vp.Session
import engine.vp.Setup
import engine.vp.Store
import engine.vp.Transport
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/** What this phone holds and whom it believes. It trusts no verifier until an anchor is given. */
class PhoneWallet(
    private val registry: Registry, val setup: Setup = Setup(emptyList()), val transport: Transport = HttpsTransport(),
    val callers: Callers = Callers(),
) {
    private val keys = PhoneKeys()
    private val custody = Custody(keys)
    private val store = Store(custody)

    /** Whether the person lets a finger or a face open the IDs too. Like the IDs it is held in memory, and a new start is without it. */
    var finger by keys::finger

    /** Whether web pages may ask for the IDs through the phone. Until the person says so, the phone's service is told nothing of them. */
    val pages get() = registry.open
    suspend fun pages(on: Boolean) = if (on) registry.allow(held()) else registry.clear()

    fun held() = store.read()
    suspend fun begin(format: String, type: String) = store.begin(format, type)

    /** The one way an ID gets in. The phone's service is told of every change, if the person allows that. */
    suspend fun finish(ref: String, credential: String) {
        store.finish(ref, credential)
        registry.offer(held())
    }

    /** The IDs that the service's [numbers] stand for. Null if it names none, or one by a number it was not given. */
    fun picked(numbers: Set<String>): Set<String>? {
        val ids = registry.ids
        return numbers.map { ids[it] ?: return null }.toSet().ifEmpty { null }
    }

    fun session(transport: Transport, picked: Set<String>?, emit: (JsonObject) -> Unit) =
        Session(setup, store, custody, transport, picked, emit)
}

class WalletApp : Application() {
    /** The walk runs inside this process and puts its own wallet here. No intent and no setting reaches it. */
    @Volatile lateinit var wallet: PhoneWallet
    val registry by lazy { Registry(this) }

    override fun onCreate() {
        super.onCreate()
        wallet = PhoneWallet(registry)
        // The IDs of an earlier start are gone, and with them what the service was told. Its numbers go before a screen can come up.
        CoroutineScope(Dispatchers.Main.immediate).launch { registry.clear() }
    }
}

/** What the person sees. */
sealed interface Screen {
    /** The IDs on this phone, by type, whether a finger or a face opens them too, and whether web pages may ask for them. */
    class Home(val types: List<String>, val finger: Boolean, val pages: Boolean) : Screen
    data object Working : Screen
    class Ask(val view: JsonObject, val digest: String) : Screen

    /** The request was refused. [view] says who asked, if that was proven. [picked] is whether the person had picked an ID for it. */
    class Refusal(val code: String, val view: JsonObject?, val picked: Boolean = false) : Screen

    /** It is over. [next] is where the verifier sends the person. */
    class Over(val end: End, val code: String? = null, val next: String? = null) : Screen
}

enum class End { SHARED, DECLINED, NOTHING_SENT, UNCERTAIN }

/**
 * One request, from a link or a page to its end, over one engine session. Its calls come one after another. It reaches the IDs
 * the person [picked] for it in the phone's list, or all of them if there was no list.
 */
class Presentation(
    private val wallet: PhoneWallet, unlock: Unlock, private val picked: Set<String>?, private val draw: (Screen) -> Unit,
) {
    /** Notes the moment an answer starts to leave: from then on no screen may say that nothing did. */
    private class Noting(private val inner: Transport) : Transport {
        @Volatile var posting = false
        override fun fetch(request: HttpRequest) = inner.fetch(request)
        override fun post(request: HttpRequest, plaintextSha256: String): HttpReply {
            posting = true
            return inner.post(request, plaintextSha256)
        }
    }

    private val transport = Noting(wallet.transport)
    private val events = mutableListOf<JsonObject>()
    private val session = wallet.session(transport, picked) { events += it }
    private val thread = Dispatchers.IO.limitedParallelism(1) + unlock

    /** Whether the person has only to read how it ended. */
    var ended = false
        private set

    private fun show(screen: Screen) {
        ended = screen is Screen.Refusal || screen is Screen.Over
        draw(screen)
    }

    /** What the page gets, as the platform's JSON. It is there once the person shared. */
    val answer: String? get() = events.lastOrNull { it.text("event") == "answer" }?.let { JsonObject(it - "event").toString() }

    suspend fun open(url: String) = open("open", "url" to url)
    suspend fun openForPage(origin: String, request: String) = open("open-for-page", "origin" to origin, "request" to request)

    private suspend fun open(name: String, vararg members: Pair<String, String>) {
        show(Screen.Working)
        val failed = run("unlock") ?: run(name, *members)
        val last = events.lastOrNull()
        show(when {
            failed != null -> Screen.Refusal(failed, null)
            last?.text("event") == "view" -> Screen.Ask(last["view"] as JsonObject, last.text("digest")!!)
            else -> Screen.Refusal(last?.text("code") ?: "unknown", last?.get("view") as? JsonObject, picked != null)
        })
    }

    /** The person's yes to the view with this [digest]. The phone asks for the unlock before anything is signed. */
    suspend fun share(digest: String) {
        val failed = run("grant", "digest" to digest)
        // On the page route a yes that is refused comes as an event, like any refusal.
        end(End.SHARED, failed ?: events.last().takeIf { it.text("event") == "refused" }?.text("code"))
    }

    suspend fun decline() = end(End.DECLINED, run("deny"))

    /** The person has read how it ended. If that was a refusal, the one who asked hears of it now, where they may. */
    suspend fun close() {
        run("dismiss")
    }

    private fun end(wanted: End, failed: String?) = show(when {
        failed == null -> Screen.Over(wanted, next = events.lastOrNull { it.text("event") == "redirect" }?.text("uri"))
        // A no is a no, whether or not the verifier heard it: the message holds nothing of the ID.
        wanted == End.DECLINED -> Screen.Over(wanted, failed)
        transport.posting -> Screen.Over(End.UNCERTAIN, failed)
        else -> Screen.Over(End.NOTHING_SENT, failed)
    })

    /** Runs one op and returns the code it was refused with. An unexpected fault ends the same way, with nothing told of it. */
    private suspend fun run(name: String, vararg members: Pair<String, String>): String? = withContext(thread) {
        try {
            session.handle(JsonObject(mapOf("op" to JsonPrimitive(name)) + members.associate { (key, value) -> key to JsonPrimitive(value) }))
            null
        } catch (e: Refused) {
            e.code
        } catch (e: CancellationException) {
            throw e
        } catch (_: Exception) {
            "fault"
        }
    }
}

fun JsonObject.text(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull
