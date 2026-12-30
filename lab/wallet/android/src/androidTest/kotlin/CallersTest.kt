// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.credentials.CredentialOption
import android.os.Bundle
import android.service.credentials.CredentialProviderService
import android.service.credentials.GetCredentialRequest
import androidx.credentials.provider.CallingAppInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.Until
import engine.vp.Call
import engine.vp.Kind
import engine.vp.PID_CLAIMS
import engine.vp.PID_TYPE
import engine.vp.W
import engine.vp.at
import engine.vp.issueSdJwt
import engine.vp.sha256
import engine.vp.with
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import org.junit.Test
import org.junit.runner.RunWith
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** Who may start the page route, and whose word on the page counts. The app itself stands in for both. */
@RunWith(AndroidJUnit4::class)
class CallersTest : Walk() {
    private val signer by lazy { app.packageManager.getPackageInfo(app.packageName, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo!! }
    private val certificate: String by lazy {
        sha256(signer.apkContentsSigners.single().toByteArray()).joinToString(":") { "%02X".format(it) }
    }

    @Test
    fun theStarterIsChecked() {
        starts(Callers(), "page_caller")
        starts(Callers(service = App(app.packageName, "00:".repeat(31) + "00")), "page_caller")
        starts(Callers(service = App(app.packageName, certificate)), "page_caller", forResult = false)
        // The right starter gets past the check. It handed over nothing, which is the next thing to be refused.
        starts(Callers(service = App(app.packageName, certificate)), "page_request")
    }

    /** An app that says who the page is. The browser's name alone, or its certificate alone, does not make its word count. */
    @Test
    fun theOriginComesFromTheBrowserAlone() {
        val page = "https://verifier.test.example"
        fun said(name: String, callers: Callers, origin: String? = page) = callers.origin(CallingAppInfo(name, signer, origin))
        val known = Callers(browser = App(app.packageName, certificate))
        assertEquals(page, said(app.packageName, known))
        assertNull(said(app.packageName, known, origin = null), "an app that speaks for itself")
        assertNull(said("org.example.other", known), "the certificate under another name")
        assertNull(said(app.packageName, Callers(browser = App(app.packageName, "00:".repeat(31) + "00"))), "the name with another certificate")
        assertNull(said(app.packageName, Callers()), "another app than Chrome")
        assertNull(said("com.android.chrome", Callers()), "another app under Chrome's name")
    }

    /** All of it is right but the entry: the starter, the browser, the page and what it asks for. */
    @Test
    fun aRequestIsForAnEntryOfThisWallet() {
        val self = App(app.packageName, certificate)
        val service = Told()
        val call = Call(kind = Kind.UNSIGNED)
        hold(call.exchange, Callers(self, self), told(service))
        refused(starts(page(call, "0b8a4a4e-3c0e-4c4b-9b53-3d3f6a0f4b11")), "page_entry")
        refused(starts(page(call, null)), "page_entry")
        val (ours, another) = service.given.first().map { it.id }
        // A set of entries counts only if all of them are this wallet's, and there is one.
        refused(starts(page(call, null, listOf(ours, "0b8a4a4e-3c0e-4c4b-9b53-3d3f6a0f4b11"))), "page_entry")
        refused(starts(page(call, null, emptyList())), "page_entry")
        for (right in listOf(page(call, ours), page(call, null, listOf(ours)), page(call, ours, listOf(ours, another)))) {
            val home = starts(right)
            asks(call.origin.removePrefix("https://"))
            press("decline")
            run.runOnMainSync { home.finish() }
        }
    }

    /** The phone lists two personal IDs and a driver's license, and the person picks there. The request reaches what was picked. */
    @Test
    fun aRequestReachesOnlyWhatWasPicked() {
        val self = App(app.packageName, certificate)
        val service = Told()
        val person = Call(kind = Kind.UNSIGNED)
        val both = Call(kind = Kind.UNSIGNED).apply {
            val queries = listOf(this, Call(W.W2)).map { it.exchange.claims.at("dcql_query/credentials/0") }
            set("dcql_query/credentials", JsonArray(queries))
        }
        val wallet = hold(person.exchange, Callers(self, self), told(service))
        runBlocking {
            val (id, key) = wallet.begin("dc+sd-jwt", PID_TYPE)
            wallet.finish(id, issueSdJwt(PID_TYPE, key, PID_CLAIMS.with("given_name", "Max")))
        }
        val (erika, license, max) = service.given.first().map { it.id }

        fun reaches(page: Intent, words: List<String>, not: List<String>) {
            val home = starts(page)
            shows("title", R.string.ask_title, person.origin.removePrefix("https://"))
            val all = device.wait(Until.findObject(own("screen")), WAIT).texts()
            assertEquals(words to emptyList(), words.filter { it in all } to not.filter { it in all }, "$all")
            press("decline")
            run.runOnMainSync { home.finish() }
        }
        for ((number, given, other) in listOf(Triple(erika, "Erika", "Max"), Triple(max, "Max", "Erika"))) {
            for (page in listOf(page(person, number), page(person, null, listOf(number)))) {
                reaches(page, listOf("Personal ID", given), listOf("Driver's license", other))
            }
        }
        reaches(page(both, null, listOf(max, license)), listOf("Personal ID", "Max", "Driver's license"), emptyList())

        // Nothing is taken from the rest of the wallet to make a request fit.
        for ((call, number) in listOf(person to license, both to max, both to license)) {
            for (page in listOf(page(call, number), page(call, null, listOf(number)))) {
                refused(starts(page), "dq_not_met", app.getString(R.string.refused_not_picked))
            }
        }
    }

    /** The result would go to the service, but another activity than the service's started this and hands its own result on. */
    @Test
    fun aResultThatWasHandedOnDoesNotCount() {
        val self = App(app.packageName, certificate)
        val service = Told()
        val call = Call(kind = Kind.UNSIGNED)
        hold(call.exchange, Callers(self, self), told(service))
        val page = page(call, service.given.first().first().id)
        val home = starts(page)
        asks(call.origin.removePrefix("https://"))
        run.runOnMainSync {
            val between = ActivityLifecycleMonitorRegistry.getInstance().getActivitiesInStage(Stage.RESUMED).single()
            between.startActivity(Intent(page).addFlags(Intent.FLAG_ACTIVITY_FORWARD_RESULT))
            between.finish()
        }
        refused(home, "page_caller")
    }

    /** The person lets pages ask, so [service] is told of the IDs. */
    private fun told(service: Told) = Registry(app, service).also { runBlocking { it.allow(emptyList()) } }

    /** What the service hands over once the person picked the entry with this [number], or this [set] of entries. */
    private fun page(call: Call, number: String?, set: List<String>? = null): Intent {
        val asked = Bundle().apply { putString("androidx.credentials.BUNDLE_KEY_REQUEST_JSON", call.request()) }
        val option = CredentialOption.Builder("androidx.credentials.TYPE_DIGITAL_CREDENTIAL", asked, Bundle()).build()
        val caller = android.service.credentials.CallingAppInfo(app.packageName, signer, call.origin)
        return Intent(app, PageActivity::class.java)
            .putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST, GetCredentialRequest(caller, listOf(option)))
            .putExtra("$EXTRA.CREDENTIAL_ID", number)
            .apply {
                if (set == null) return@apply
                putExtra("$EXTRA.CREDENTIAL_SET_ID", "a set")
                putExtra("$EXTRA.CREDENTIAL_SET_ELEMENT_LENGTH", set.size)
                set.forEachIndexed { i, id -> putExtra("$EXTRA.CREDENTIAL_SET_ELEMENT_ID_$i", id) }
            }
    }

    private fun starts(callers: Callers, code: String, forResult: Boolean = true) {
        app.wallet = PhoneWallet(app.registry, callers = callers)
        refused(starts(Intent(app, PageActivity::class.java), forResult), code)
    }

    private fun starts(page: Intent, forResult: Boolean = true): Activity {
        val home = run.startActivitySync(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        run.runOnMainSync { if (forResult) home.startActivityForResult(page, 1) else home.startActivity(page) }
        return home
    }

    private fun refused(home: Activity, code: String, why: String? = null) {
        shows("title", R.string.refused_title)
        if (why != null) assertNotNull(device.wait(Until.findObject(By.text(why)), WAIT), "the screen says: $why")
        assertNotNull(device.wait(Until.findObject(By.textContains(code)), WAIT), "the reason code is on the screen: $code")
        assertFalse(device.hasObject(own("share")), "a refused request cannot be answered")
        press("close")
        run.runOnMainSync { home.finish() }
    }

    private companion object {
        const val EXTRA = "androidx.credentials.registry.provider.extra"
    }
}
