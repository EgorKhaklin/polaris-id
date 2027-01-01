// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.os.SystemClock
import androidx.credentials.registry.digitalcredentials.mdoc.MdocEntry
import androidx.credentials.registry.digitalcredentials.sdjwt.SdJwtEntry
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.Until
import engine.vp.MDL_ELEMENTS
import engine.vp.MDL_TYPE
import engine.vp.PID_CLAIMS
import engine.vp.PID_TYPE
import engine.vp.issueMdoc
import engine.vp.issueSdJwt
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the phone's credential service is told of the IDs, and when. The test stands in for the service. */
@RunWith(AndroidJUnit4::class)
class RegistryTest : Walk() {
    private val service = Told()
    private val registry = Registry(app, service)

    @Test
    fun everyChangeIsTold() = runBlocking {
        val wallet = PhoneWallet(registry)
        wallet.pages(true)
        val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
        assertEquals(emptyList(), service.holds, "a key is no ID")
        wallet.finish(id, issueSdJwt(PID_TYPE, idKey, PID_CLAIMS))
        val first = service.given.first()
        assertEquals(listOf(PID_TYPE), first.map { (it as SdJwtEntry).verifiableCredentialType })
        assertEquals(mapOf(first.single().id to id), registry.ids)

        val (license, licenseKey) = wallet.begin("mso_mdoc", MDL_TYPE)
        wallet.finish(license, issueMdoc(MDL_TYPE, licenseKey, MDL_ELEMENTS))
        val both = service.given.first()
        assertEquals(listOf(SdJwtEntry::class, MdocEntry::class), both.map { it::class })
        assertEquals(both.map { it.id }.zip(listOf(id, license)).toMap(), registry.ids, "the numbers are replaced as a whole")
        assertTrue(first.none { it.id in registry.ids }, "an old number counts no longer")
        for (claim in (both[0] as SdJwtEntry).claims) assertNull(claim.value, "no value is told")
        for (field in (both[1] as MdocEntry).fields) assertNull(field.fieldValue, "no value is told")

        assertEquals(registry.ids, Registry(app, service).ids, "the numbers are there for the next process")
        service.takes = false
        registry.offer(emptyList())
        assertEquals(emptyMap(), registry.ids, "they are taken back even if the service does not answer")
    }

    /** Before the person allows it, the service hears nothing. After they take it back, it holds nothing and hears nothing new. */
    @Test
    fun theServiceIsToldOnlyWhatThePersonAllows() {
        val wallet = PhoneWallet(registry)
        fill(wallet)
        assertEquals(0, service.given.size, "nobody spoke to the service")

        runBlocking { wallet.pages(true) }
        assertEquals(2, service.holds.size, "the IDs that were there before")
        fill(wallet)
        assertEquals(4, service.holds.size, "and those that came after")

        runBlocking { wallet.pages(false) }
        assertEquals(emptyList(), service.holds, "the service holds nothing")
        assertEquals(emptyMap(), registry.ids, "and none of its numbers counts")
        val before = service.given.size
        fill(wallet)
        assertEquals(before, service.given.size, "nor does it hear of a new ID")
    }

    @Test
    fun theSwitchIsThePersons() {
        app.wallet = PhoneWallet(registry)
        fill(app.wallet)
        home()
        switched("pages", false)
        assertEquals(0, service.given.size, "nobody spoke to the service")
        press("pages")
        switched("pages", true)
        assertEquals(2, service.holds.size)
        picture("pages-1-on")

        // The service does not give it back: the switch does not say that it did, but no entry counts any longer.
        service.takes = false
        press("pages")
        assertNull(device.wait(Until.findObject(own("pages").checked(false)), 3_000), "the switch does not say so")
        switched("pages", true)
        assertEquals(emptyMap(), registry.ids)

        // Their word counts all the same: the service hears of no other ID.
        service.takes = true
        fill(app.wallet)
        assertEquals(2, service.holds.size)
        press("pages")
        switched("pages", false)
        assertEquals(emptyList(), service.holds, "the service holds nothing")
        picture("pages-2-off")
    }

    /** A phone without the service: nothing is told, and the switch can be turned off again. */
    @Test
    fun aPhoneWithoutTheServiceIsNotStuck() {
        service.takes = false
        val wallet = PhoneWallet(registry)
        fill(wallet)
        runBlocking { wallet.pages(true) }
        assertEquals(emptyMap(), registry.ids)
        runBlocking { wallet.pages(false) }
        assertFalse(wallet.pages)
    }

    /** The person turns it off and is gone at once. The service is still told. */
    @Test
    fun turnedOffItEndsEvenIfTheScreenIsGone() {
        val gate = CompletableDeferred<Unit>()
        app.wallet = PhoneWallet(Registry(app, slow(gate)))
        fill(app.wallet)
        home()
        press("pages")
        switched("pages", true)
        assertEquals(2, service.holds.size)
        press("pages")
        device.waitForIdle()
        run.runOnMainSync { ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).single().finish() }
        assertTrue(device.wait(Until.gone(own("title")), WAIT), "the screen is gone")
        // Android tells an activity that it is over a little after it is out of sight.
        Thread.sleep(2_000)
        assertEquals(2, service.holds.size, "the service has not answered yet")
        gate.complete(Unit)
        val end = SystemClock.uptimeMillis() + WAIT
        while (service.holds.isNotEmpty()) {
            assertTrue(SystemClock.uptimeMillis() < end, "the service holds nothing")
            Thread.sleep(100)
        }
    }

    /** A link is refused while the service has not answered yet. The list, which now says no, comes once the person closed that. */
    @Test
    fun aRefusalThatComesMeanwhileStays() {
        val gate = CompletableDeferred<Unit>()
        app.wallet = PhoneWallet(Registry(app, slow(gate)))
        fill(app.wallet)
        home()
        press("pages")
        switched("pages", true)
        press("pages")
        device.waitForIdle()
        refusedMeanwhile()
        gate.complete(Unit)
        until("the service holds nothing") { service.holds.isEmpty() && !app.wallet.pages }
        assertEquals(app.getString(R.string.refused_title), title(), "the refusal is still there")
        press("close")
        switched("pages", false)
    }

    /** The service, which forgets only once the [gate] is open. */
    private fun slow(gate: CompletableDeferred<Unit>) = object : Service by service {
        override suspend fun clear(): Boolean {
            gate.await()
            return service.clear()
        }
    }

    /** The IDs are held in memory, so a new start has none. */
    @Test
    fun anIdThatIsGoneIsNotOffered() {
        runBlocking {
            val wallet = PhoneWallet(registry)
            wallet.pages(true)
            val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
            wallet.finish(id, issueSdJwt(PID_TYPE, idKey, PID_CLAIMS))
            assertEquals(1, registry.ids.size)
        }
        run.runOnMainSync { app.onCreate() }
        assertEquals(emptyList(), app.wallet.held())
        assertEquals(emptyMap(), registry.ids)
        runBlocking { registry.offer(app.wallet.held()) }
        assertEquals(emptyList(), service.holds, "the service has nothing left to offer")
    }
}
