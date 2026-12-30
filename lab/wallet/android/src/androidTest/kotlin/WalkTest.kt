// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.content.Intent
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Direction
import androidx.test.uiautomator.Until
import engine.vp.Exchange
import engine.vp.MDL_ELEMENTS
import engine.vp.MDL_NAMESPACE
import engine.vp.Pki
import engine.vp.Templates
import engine.vp.W
import engine.vp.arr
import engine.vp.flipSignature
import engine.vp.obj
import engine.vp.openJwe
import engine.vp.without
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * The app from the outside, with test IDs: what a person sees and presses, and what leaves. This test plays the
 * issuer and the verifier with the engine's own helpers. The phone's PIN is set by walk.sh and typed into the system's prompt.
 */
@RunWith(AndroidJUnit4::class)
class WalkTest : Walk() {
    @Test
    fun showAskUnlockAnswerSdJwt() = answers(W.W1, "id")

    @Test
    fun showAskUnlockAnswerMdoc() = answers(W.W2, "license")

    @Test
    fun showDecline() {
        val exchange = Exchange(Templates.eudi(W.W1))
        ask(exchange)
        press("decline")
        shows("title", R.string.over_declined)
        picture("decline-2-told")
        // The one post is the refusal, and no key was asked for.
        val told = answer(exchange)
        assertEquals("\"access_denied\"", told["error"].toString())
        assertNull(told["vp_token"])
    }

    @Test
    fun unlockGivenUp() {
        val exchange = Exchange(Templates.eudi(W.W1))
        ask(exchange)
        press("share")
        assertNotNull(prompt(), "the phone asks for the unlock")
        assertEquals(1, exchange.events.size, "nothing leaves before the unlock")
        device.pressBack()
        // The first press may only close the keyboard of the PIN prompt.
        if (device.wait(Until.hasObject(own("title")), 3_000) != true) device.pressBack()
        shows("title", R.string.over_nothing)
        picture("unlock-given-up")
        assertEquals(1, exchange.events.size, "nothing left")
    }

    @Test
    fun aYesTooLate() {
        val exchange = Exchange(Templates.eudi(W.W1))
        ask(exchange)
        exchange.nanos += 121_000_000_000
        press("share")
        shows("title", R.string.over_nothing)
        assertNotNull(device.findObject(By.text(app.getString(R.string.over_late_note))))
        assertEquals(1, exchange.events.size, "nothing left")
    }

    /** The five refusals a person has to see, because the verifier hears nothing of them. */
    @Test
    fun showRefuse() {
        refuses("prefix", "url_prefix", sent = 0) { clientId("x509_san_dns:verifier.example") }
        refuses("client-id", "ci_mismatch") { url["client_id"] = "x509_hash:" + "A".repeat(43) }
        refuses("typ", "ro_typ") { setHeader("typ", "JWT") }
        refuses("typ-missing", "ro_typ") { header = header.without("typ") }
        refuses("signature", "ro_signature") { wire = ::flipSignature }
    }

    /** The phone holds no such ID. Who asked is proven, so Close tells them no, and the screen said that before. */
    @Test
    fun aProvenSenderIsToldNo() {
        val exchange = Exchange(Templates.eudi(W.W1)).apply { set("dcql_query/credentials/0/meta/vct_values/0", "urn:example:other") }
        hold(exchange)
        open(exchange)
        shows("title", R.string.refused_title)
        for (words in listOf(app.getString(R.string.refused_from, "Test Verifier Organization"), app.getString(R.string.refused_close))) {
            assertNotNull(device.findObject(By.text(words)), words)
        }
        picture("refuse-proven")
        assertEquals(1, exchange.events.size, "nothing leaves before the person closes it")
        press("close")
        shows("title", R.string.home_title)
        val told = answer(exchange)
        assertEquals("\"access_denied\"", told["error"].toString())
        assertNull(told["vp_token"])
    }

    /** The person leaves without pressing Close, as people do, and opens the next link. */
    @Test
    fun aNewLinkWaitsForTheEnd() {
        val first = named(W.W1, "first")
        ask(first)
        val early = named(W.W2, "early")
        hold(early)
        open(early, anew = false)
        assertFalse(device.wait(Until.hasObject(By.text(LICENSE)), 3_000), "nothing changes while the person decides")
        assertEquals(0, early.events.size, "a link that came too early is not fetched")
        press("decline")
        shows("title", R.string.over_declined)

        val second = named(W.W2, "second").apply { wire = ::flipSignature }
        hold(second)
        device.pressHome()
        open(second, anew = false)
        shows("title", R.string.refused_title)

        val third = named(W.W2, "third")
        hold(third)
        device.pressHome()
        open(third, anew = false)
        asks("Test Verifier Organization")
        assertNotNull(device.findObject(By.text(LICENSE)))
        val all = listOf(first, early, second, third)
        assertEquals(listOf(2, 0, 1, 1), all.map { it.events.size })
        assertEquals(listOf("first", "second", "third"), fetched(all), "the link that came too early is not opened later either")
    }

    @Test
    fun anOldLinkIsNotOpenedAgain() {
        val old = named(W.W1, "old")
        hold(old)
        run.targetContext.startActivity(link(old.launchUrl()).addFlags(Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY))
        started()
        assertEquals(0, old.events.size, "nothing is fetched")

        // The old link has had its time once a new one is on the screen.
        val fresh = named(W.W2, "fresh")
        hold(fresh)
        open(fresh, anew = false)
        asks("Test Verifier Organization")
        assertNotNull(device.findObject(By.text(LICENSE)))
        assertEquals(listOf("fresh"), fetched(listOf(old, fresh)), "the old link is not opened later either")
    }

    /** A request at an address of its own. */
    private fun named(w: W, name: String) = Exchange(Templates.eudi(w)).apply { url["request_uri"] += "-$name" }

    /** The names of the requests that were fetched. One that is fetched late goes through the verifier that is there by then. */
    private fun fetched(all: List<Exchange>) = all.flatMap { it.events }.filter { "/request.jwt/" in it.url }.map { it.url.substringAfterLast("-") }

    @Test
    fun aLongRequestSaysThatThereIsMore() {
        val asked = listOf("portrait") + (MDL_ELEMENTS.keys - "portrait")
        val exchange = Exchange(Templates.eudi(W.W2)).apply {
            set("dcql_query/credentials/0/claims", asked.map { obj("path" to arr(MDL_NAMESPACE, it)) })
        }
        hold(exchange)
        open(exchange)
        shows("title", R.string.ask_title, "Test Verifier Organization")
        assertNotNull(device.findObject(By.text("a picture (4 characters)")), "a picture is not printed as a text")
        assertNotNull(device.wait(Until.findObject(own("more")), WAIT), "the screen says that there is more")
        picture("long-1-more")
        // What a turn says of the end is not always right, and a slow phone is still moving after it. So the note is asked.
        val page = device.findObject(By.clazz("android.widget.ScrollView"))
        for (turn in 1..10) if (device.wait(Until.gone(own("more")), 1_000L) != true) page.scroll(Direction.DOWN, 1f)
        val gone = device.wait(Until.gone(own("more")), WAIT)
        picture("long-2-end")
        assertEquals(true, gone, "and says so no longer at the end")
        assertNotNull(device.findObject(By.textStartsWith("Technical entries")), "the last line")
    }

    /** A verifier can ask whether there is such an ID, and for nothing in it. */
    @Test
    fun aRequestForNoDetailsSaysSo() {
        val exchange = Exchange(Templates.eudi(W.W1)).apply { remove("dcql_query/credentials/0/claims") }
        hold(exchange)
        open(exchange)
        shows("title", R.string.ask_title, "Test Verifier Organization")
        val all = device.wait(Until.findObject(own("screen")), WAIT).texts()
        picture("no-details")
        assertEquals(app.getString(R.string.ask_nothing), all[all.indexOf(app.getString(R.string.ask_asked)) + 1])
        for (value in listOf("Erika", "Mustermann")) assertFalse(value in all, value)
    }

    /** Nothing was asked for, and the birth date leaves all the same: no line may say that nothing leaves. */
    @Test
    fun aBirthDateThatAlwaysLeavesIsShown() {
        val exchange = Exchange(Templates.eudi(W.W1)).apply { remove("dcql_query/credentials/0/claims") }
        hold(exchange, always = setOf("birthdate"))
        open(exchange)
        shows("title", R.string.ask_title, "Test Verifier Organization")
        val all = device.wait(Until.findObject(own("screen")), WAIT).texts()
        picture("no-details-birth-date")
        val card = listOf(
            "They asked for", "No details from your ID.",
            "Leaves with it", "This ID cannot be shown without these.", "Date of birth", "1984-08-12",
        )
        assertEquals(card, all.drop(all.indexOf(card[0])).take(card.size))
    }

    @Test
    fun aVehicleCategoryHasAWord() {
        val exchange = Exchange(Templates.eudi(W.W2)).apply {
            set("dcql_query/credentials/0/claims", arr(obj("path" to arr(MDL_NAMESPACE, "driving_privileges"))))
        }
        hold(exchange)
        open(exchange)
        shows("title", R.string.ask_title, "Test Verifier Organization")
        val all = device.wait(Until.findObject(own("screen")), WAIT).texts()
        picture("vehicle-category")
        assertEquals("Vehicle category: B", all[all.indexOf("Vehicles you may drive") + 1])
        assertFalse(app.getString(R.string.ask_nothing) in all, "something was asked for")
    }

    @Test
    fun aLinkIsRefusedWithoutAnAnchor() {
        app.wallet = PhoneWallet(app.registry)
        run.targetContext.startActivity(link("haip-vp://authorize?client_id=a&request_uri=https%3A%2F%2Fa.example"))
        shows("title", R.string.refused_title)
        assertNotNull(device.findObject(By.textContains("no_anchor")))
    }

    // ------------------------------------------------------------------ the steps

    private fun answers(w: W, name: String) {
        // The verifier chooses the names in its query, so no screen shows them.
        val exchange = Exchange(Templates.eudi(w)).apply { set("dcql_query/credentials/0/id", "approved_by_an_office") }
        ask(exchange, name)
        assertFalse(device.hasObject(By.textContains("approved")), "a name the verifier made up")
        share { assertEquals(1, exchange.events.size, "nothing leaves before the unlock") }
        shows("title", R.string.over_shared)
        picture("$name-2-shared")
        assertEquals(2, exchange.events.size, "one request fetched, one answer sent")
        val token = answer(exchange)["vp_token"] as JsonObject
        assertEquals(setOf("approved_by_an_office"), token.keys)
    }

    private fun refuses(name: String, code: String, sent: Int = 1, change: Exchange.() -> Unit) {
        val exchange = Exchange(Templates.eudi(W.W1)).apply(change)
        hold(exchange)
        open(exchange)
        shows("title", R.string.refused_title)
        assertNotNull(device.wait(Until.findObject(By.textContains(code)), WAIT), "the reason code is on the screen: $code")
        assertFalse(device.hasObject(own("share")), "a refused request cannot be answered")
        picture("refuse-$name")
        press("close")
        shows("title", R.string.home_title)
        assertEquals(sent, exchange.events.size, "a request whose sender is not proven gets no answer")
    }

    /** Brings the wallet to the consent screen, which must show who asks and each claim with its value. */
    private fun ask(exchange: Exchange, name: String? = null) {
        hold(exchange)
        open(exchange)
        asks("Test Verifier Organization", name)
    }

    private fun open(exchange: Exchange, anew: Boolean = true) = run.targetContext.startActivity(link(exchange.launchUrl(), anew))

    /** The one answer that was sent, opened with the verifier's key. */
    private fun answer(exchange: Exchange): JsonObject {
        val body = exchange.events.drop(1).single().body.decodeToString()
        return Json.parseToJsonElement(openJwe(body.removePrefix("response="), Pki.encryption)) as JsonObject
    }

    private companion object {
        const val LICENSE = "Driver's license"
    }
}
