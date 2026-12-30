// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.content.Intent
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.Until
import engine.vp.Exchange
import engine.vp.Pki
import engine.vp.Templates
import engine.vp.W
import engine.vp.jweHeader
import engine.vp.openJwe
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Test
import org.junit.runner.RunWith
import java.util.Base64
import java.util.regex.Pattern
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The holder's choice to let a finger open the IDs, on an emulator: its sensor takes a finger that walk.sh lays on it. The finger
 * ONE is the holder's, enrolled in the phone's own settings, and OTHER is nobody's.
 */
@RunWith(AndroidJUnit4::class)
class FingerTest : Walk() {
    private val exchange = Exchange(Templates.eudi(W.W1))

    @Test
    fun aNewWalletAsksForThePinAlone() {
        enroll()
        wallet()
        fill(app.wallet)
        ask()
        press("share")
        aFingerDoesNothing()
        type()
        shows("title", R.string.over_shared)
    }

    @Test
    fun aFingerDoesNotTurnTheSwitchOn() {
        enroll()
        wallet()
        press("finger")
        aFingerDoesNothing()
        device.pressBack()
        if (device.wait(Until.hasObject(own("title")), 3_000) != true) device.pressBack()
        switched(false)
        turn(true)
    }

    /** A link is refused while the phone asks for the PIN. The list, which now says yes, comes once the person closed that. */
    @Test
    fun aRefusalThatComesMeanwhileStays() {
        app.wallet = PhoneWallet(app.registry)
        home()
        press("finger")
        assertNotNull(prompt(), "the phone asks for its PIN")
        refusedMeanwhile()
        type()
        until("the PIN counts") { app.wallet.finger }
        assertEquals(app.getString(R.string.refused_title), title(), "the refusal is still there")
        press("close")
        switched(true)
    }

    /** A verifier's link comes while the phone asks for the PIN. The person finds the request, and the switch is turned. */
    @Test
    fun aLinkThatComesMeanwhileIsNotLost() {
        wallet()
        fill(app.wallet)
        press("finger")
        assertNotNull(prompt(), "the phone asks for its PIN")
        run.targetContext.startActivity(link(exchange.launchUrl(), anew = false))
        val end = SystemClock.uptimeMillis() + WAIT
        while (exchange.events.isEmpty()) {
            assertTrue(SystemClock.uptimeMillis() < end, "the request is fetched")
            Thread.sleep(200)
        }
        type()
        asks("Test Verifier Organization")
        press("decline")
        shows("title", R.string.over_declined)
        home()
        switched(true)
    }

    @Test
    fun turnedOffItEndsForEveryId() {
        enroll()
        wallet()
        turn(true)
        fill(app.wallet)
        home()
        picture("finger-1-on")
        turn(false)
        picture("finger-2-off")
        ask()
        press("share")
        aFingerDoesNothing()
        type()
        shows("title", R.string.over_shared)
    }

    /** An ID added while it was on, then off, then on again: that ID was not added since. */
    @Test
    fun turnedOnAgainItCountsForNewIdsOnly() {
        enroll()
        wallet()
        turn(true)
        fill(app.wallet)
        turn(false)
        turn(true)
        ask()
        press("share")
        aFingerDoesNothing()
        type()
        shows("title", R.string.over_shared)
    }

    /** The phone ended the app while it was on, and brings its screen back: a new wallet, and nobody has pressed anything. */
    @Test
    fun aScreenThatComesBackAsksForNothing() {
        wallet()
        turn(true)
        app.wallet = PhoneWallet(app.registry, exchange.setup, exchange)
        run.runOnMainSync { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).single().recreate() }
        val look = { device.wait(Until.findObject(field()), 5_000) }
        switched(false)
        assertNull(look(), "no prompt comes up by itself")
        switched(false)
        // The same look finds one that is asked for. A phone too slow for it fails here, and does not pass for silence above.
        press("finger")
        assertNotNull(look(), "a prompt that is asked for comes")
        type()
        switched(true)
    }

    @Test
    fun thePinOpensWhereNoFingerIsEnrolled() {
        forget()
        wallet()
        turn(true)
        fill(app.wallet)
        ask()
        press("share")
        type()
        shows("title", R.string.over_shared)
    }

    @Test
    fun thePinOpensAfterFiveRefusedFingers() {
        enroll()
        wallet()
        turn(true)
        fill(app.wallet)
        ask()
        press("share")
        asksForAFinger()
        repeat(5) { finger(OTHER) }
        type()
        shows("title", R.string.over_shared)
    }

    /** The same request, answered with the same ID: once after a finger, once after the PIN. */
    @Test
    fun theAnswerDoesNotSayWhatOpenedIt() {
        enroll()
        for (w in W.entries) {
            val exchange = Exchange(Templates.eudi(w))
            wallet(exchange)
            turn(true)
            fill(app.wallet)
            val (finger, pin) = listOf(true, false).map { finger ->
                ask(exchange)
                press("share")
                asksForAFinger()
                if (finger) finger(ONE) else {
                    assertNotNull(device.findObject(USE_PIN), "the prompt offers the PIN beside the finger").click()
                    type()
                }
                shows("title", R.string.over_shared)
                exchange.events.last().body.decodeToString().removePrefix("response=")
            }
            assertEquals(jweHeader(finger).keys, jweHeader(pin).keys)
            assertEquals(unsigned(finger), unsigned(pin), "but for the holder's signature the answers are the same")
        }
    }

    // ------------------------------------------------------------------ the steps

    /** The app with a new wallet and no ID yet. */
    private fun wallet(exchange: Exchange = this.exchange) {
        app.wallet = PhoneWallet(app.registry, exchange.setup, exchange)
        home()
    }

    /** Turns the switch, which asks for the PIN. */
    private fun turn(on: Boolean) {
        home()
        switched(!on)
        press("finger")
        type()
        switched(on)
    }

    private fun switched(on: Boolean) = switched("finger", on)

    private fun ask(exchange: Exchange = this.exchange) {
        run.targetContext.startActivity(link(exchange.launchUrl()))
        asks("Test Verifier Organization")
    }

    private fun asksForAFinger() = assertNotNull(device.wait(Until.findObject(USE_PIN), WAIT), "the prompt waits for a finger")

    /** The prompt wants the PIN at once. The holder's finger on the sensor changes nothing, and nothing leaves. */
    private fun aFingerDoesNothing() {
        assertNotNull(prompt(), "the phone asks for its PIN")
        val sent = exchange.events.size
        finger(ONE)
        Thread.sleep(3_000)
        assertNotNull(prompt(), "the phone still asks for its PIN")
        assertEquals(sent, exchange.events.size)
    }

    /** What the verifier reads, without the 64 bytes of the holder's signature. */
    private fun unsigned(jwe: String): String {
        val answer = Json.parseToJsonElement(openJwe(jwe, Pki.encryption)) as JsonObject
        val shown = ((answer["vp_token"] as JsonObject).values.single() as JsonArray).single() as JsonPrimitive
        val token = shown.content
        val rest = if ("~" in token) token.substringBeforeLast('.') else {
            val bytes = Base64.getUrlDecoder().decode(token)
            val at = bytes.lastIndexOfSignature()
            (bytes.copyOf(at) + bytes.drop(at + 64)).joinToString("") { "%02x".format(it) }
        }
        return answer.toString().replace(token, rest)
    }

    /** Where the last CBOR byte string of 64 bytes begins, which is the holder's signature. */
    private fun ByteArray.lastIndexOfSignature() = (size - 64 downTo 2).first { this[it - 2] == 0x58.toByte() && this[it - 1] == 64.toByte() }

    // ------------------------------------------------------------------ the sensor

    /** Lays a finger on the sensor and takes it off. Only the computer can do that, so walk.sh does when it reads this. */
    private fun finger(number: Int) {
        run.sendStatus(2, Bundle().apply { putInt("finger", number) })
        Thread.sleep(1_500)
    }

    private fun enrolled() = app.getSystemService(BiometricManager::class.java).canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS

    /** Enrolls the finger ONE the way a person does, in the phone's own settings. */
    private fun enroll() {
        if (enrolled()) return
        run.targetContext.startActivity(Intent(Settings.ACTION_FINGERPRINT_ENROLL).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        val end = SystemClock.uptimeMillis() + 90_000
        while (!enrolled()) {
            assertTrue(SystemClock.uptimeMillis() < end, "the finger is enrolled")
            val field = device.findObject(By.pkg("com.android.settings").clazz("android.widget.EditText"))
            val next = device.findObject(By.pkg("com.android.settings").clazz("android.widget.Button").text(NEXT))
            try {
                when {
                    field != null -> {
                        field.text = pin
                        device.pressEnter()
                    }
                    next != null -> next.click()
                    else -> finger(ONE)
                }
            } catch (_: StaleObjectException) {
                // The settings went on to their next page meanwhile: look again.
            }
            device.waitForIdle()
        }
    }

    /** No finger is enrolled. A phone forgets its fingers with its screen lock, which it then gets again. */
    private fun forget() {
        if (!enrolled()) return
        shell("locksettings clear --old $pin")
        shell("locksettings set-pin $pin")
        assertFalse(enrolled(), "no finger is enrolled")
    }

    private companion object {
        const val ONE = 1
        const val OTHER = 2
        val NEXT: Pattern = Pattern.compile("more|i agree|agree|next|start|continue", Pattern.CASE_INSENSITIVE)
        val USE_PIN = By.pkg("com.android.systemui").text(Pattern.compile("use pin", Pattern.CASE_INSENSITIVE))
    }
}
