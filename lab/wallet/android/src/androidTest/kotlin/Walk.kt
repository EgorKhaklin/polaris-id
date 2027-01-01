// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.KeyguardManager
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.view.accessibility.AccessibilityNodeInfo
import android.view.accessibility.AccessibilityNodeInfo.AccessibilityAction
import android.widget.TextView
import androidx.credentials.registry.provider.digitalcredentials.DigitalCredentialEntry
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.runner.lifecycle.ActivityLifecycleMonitorRegistry
import androidx.test.runner.lifecycle.Stage
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.UiObject2
import androidx.test.uiautomator.Until
import engine.vp.Exchange
import engine.vp.MDL_ELEMENTS
import engine.vp.MDL_TYPE
import engine.vp.PID_CLAIMS
import engine.vp.PID_TYPE
import engine.vp.issueMdoc
import engine.vp.issueSdJwt
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonObject
import org.junit.Before
import org.junit.Rule
import org.junit.rules.TestWatcher
import org.junit.runner.Description
import java.io.File
import kotlin.test.assertContains
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** A service that keeps for the test what it was given, last first. [takes] is whether it does what it is asked. */
class Told(var takes: Boolean = true) : Service {
    val given = ArrayDeque<List<DigitalCredentialEntry>>()

    /** What it holds now. */
    val holds get() = given.firstOrNull().orEmpty()
    override suspend fun register(entries: List<DigitalCredentialEntry>) = takes.also { if (it) given.addFirst(entries) }
    override suspend fun clear() = takes.also { if (it) given.addFirst(emptyList()) }
}

/** The steps every walk is made of: a wallet with test IDs, and what a person does with the phone. */
abstract class Walk {
    protected val run = InstrumentationRegistry.getInstrumentation()
    protected val app = run.targetContext.applicationContext as WalletApp
    protected val device = UiDevice.getInstance(run)
    protected val pin: String get() = assertNotNull(InstrumentationRegistry.getArguments().getString("pin"), "walk.sh hands over the PIN")
    /** walk.sh hands over a PIN for its own emulator alone, never for a phone in someone's hand. */
    private val emulator = InstrumentationRegistry.getArguments().containsKey("pin")
    protected val pictures = File(app.getExternalFilesDir(null), "walk").apply { mkdirs() }

    /** On the emulator a test that fails leaves a picture and what was in front, before the phone goes home. */
    @get:Rule
    val end = object : TestWatcher() {
        override fun failed(e: Throwable, test: Description) {
            if (!emulator) return
            val name = "failed-${test.methodName}"
            val said = listOf("dumpsys window displays", "dumpsys window policy", "uptime").flatMap { shell(it).decodeToString().lines() }
            File(pictures, "$name.txt").writeText(said.filter { line -> listOf("mCurrentFocus", " showing=", "load average").any { it in line } }.joinToString("\n"))
            picture(name)
        }

        override fun finished(test: Description) {
            device.pressHome()
        }
    }

    @Before
    fun wake() {
        device.wakeUp()
        shell("wm dismiss-keyguard")
        if (!emulator) return
        val lock = app.getSystemService(KeyguardManager::class.java)
        val end = SystemClock.uptimeMillis() + WAIT
        while (true) {
            // The phone's own "isn't responding" would lie over the first screen: the answer is Wait.
            device.findObject(By.res("android", "aerr_wait"))?.click()
            if (!lock.isKeyguardLocked) return
            assertTrue(SystemClock.uptimeMillis() < end, "the phone is locked")
            Thread.sleep(2_000)
            shell("input text $pin")
            shell("input keyevent KEYCODE_ENTER")
            Thread.sleep(2_000)
        }
    }

    /**
     * A wallet with two test IDs, whose keys are in this phone's key store, and the verifier as its network. The first ID
     * cannot be shown without the claims named in [always].
     */
    protected fun hold(
        exchange: Exchange, callers: Callers = Callers(), registry: Registry = app.registry, always: Set<String> = emptySet(),
    ): PhoneWallet {
        val wallet = PhoneWallet(registry, exchange.setup, exchange, callers)
        fill(wallet, always)
        app.wallet = wallet
        return wallet
    }

    /** Two test IDs for [wallet], whose keys are in this phone's key store. */
    protected fun fill(wallet: PhoneWallet, always: Set<String> = emptySet()) {
        runBlocking {
            val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
            val plain = JsonObject(PID_CLAIMS.filterKeys { it in always })
            wallet.finish(id, issueSdJwt(PID_TYPE, idKey, JsonObject(PID_CLAIMS - always), plain))
            val (license, licenseKey) = wallet.begin("mso_mdoc", MDL_TYPE)
            wallet.finish(license, issueMdoc(MDL_TYPE, licenseKey, MDL_ELEMENTS))
        }
    }

    /** The list of IDs as it is now. The one that was on the screen before is gone first, or the test would read that. */
    protected fun home() {
        device.pressHome()
        assertTrue(device.wait(Until.gone(own("title")), WAIT), "the app is out of sight")
        run.targetContext.startActivity(Intent(app, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK))
        started()
    }

    protected fun switched(name: String, on: Boolean) =
        assertNotNull(device.wait(Until.findObject(own(name).checked(on)), WAIT), "the switch $name is ${if (on) "on" else "off"}")

    /** The consent screen, which must show who asks and each claim with its value. */
    protected fun asks(who: String, name: String? = null) {
        shows("title", R.string.ask_title, who)
        val all = device.wait(Until.findObject(own("screen")), WAIT).texts()
        for (words in listOf("Last name", "Mustermann", "First name", "Erika")) assertContains(all, words)
        name?.let { picture("$it-1-ask") }
    }

    /**
     * Presses Share. The phone asks for the unlock, and gets the PIN once [before] has looked around. There is no picture
     * of the prompt: the phone blacks it out.
     */
    protected fun share(before: () -> Unit) {
        press("share")
        assertNotNull(prompt(), "the phone asks for the unlock")
        before()
        type()
    }

    /**
     * Types the PIN into the system's prompt. The field is drawn a moment before it listens, and it listens once it has the focus.
     * Enter is an action on the field here: a key would go to the window that has the keyboard, and the prompt gets that later still.
     */
    protected fun type() {
        assertNotNull(device.wait(Until.findObject(field().focused(true)), WAIT), "the phone waits for its PIN").text = pin
        val field = run.uiAutomation.windows.mapNotNull { it.root }.filter { it.packageName == SYSTEM }
            .firstNotNullOfOrNull { it.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) }
        assertTrue(assertNotNull(field, "the PIN's field").performAction(AccessibilityAction.ACTION_IME_ENTER.id), "the PIN is entered")
    }

    // ------------------------------------------------------------------ the phone

    /** A verifier's link. [anew] clears what an earlier test left. A browser does not do that. */
    protected fun link(url: String, anew: Boolean = true) = Intent(Intent.ACTION_VIEW, Uri.parse(url)).setPackage(app.packageName)
        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or if (anew) Intent.FLAG_ACTIVITY_CLEAR_TASK else 0)

    protected fun own(id: String): BySelector = By.res(app.packageName, id)

    /** The PIN field of the system's prompt, which is another process's window. */
    protected fun prompt(): UiObject2? = device.wait(Until.findObject(field()), WAIT)

    protected fun field(): BySelector = By.pkg(SYSTEM).clazz("android.widget.EditText")

    protected fun press(id: String) = assertNotNull(device.wait(Until.findObject(own(id)), WAIT), "the button $id").click()

    protected fun shows(id: String, words: Int, vararg parts: Any) {
        val text = app.getString(words, *parts)
        assertNotNull(device.wait(Until.findObject(own(id).text(text)), WAIT), "the screen says: $text")
    }

    /**
     * A link comes while the app waits for something else, and is refused at once, because the wallet trusts no verifier. The
     * phone's own question may lie over the app, so the screen is read inside the app.
     */
    protected fun refusedMeanwhile() {
        run.targetContext.startActivity(link(NOBODYS, anew = false))
        until("the refusal is drawn") { title() == app.getString(R.string.refused_title) }
    }

    /** What the app's own screen has as its title now. */
    protected fun title(): String? {
        var title: String? = null
        run.runOnMainSync {
            val monitor = ActivityLifecycleMonitorRegistry.getInstance()
            title = listOf(Stage.RESUMED, Stage.PAUSED).flatMap(monitor::getActivitiesInStage)
                .firstNotNullOfOrNull { it.findViewById<TextView>(R.id.title) }?.text?.toString()
        }
        return title
    }

    protected fun until(what: String, done: () -> Boolean) {
        val end = SystemClock.uptimeMillis() + WAIT
        while (!done()) {
            assertTrue(SystemClock.uptimeMillis() < end, what)
            Thread.sleep(100)
        }
    }

    /** The app was just started, and its list of IDs comes. How long that takes is the emulator's time, not the wallet's: walk.sh prints it. */
    protected fun started() {
        val began = SystemClock.uptimeMillis()
        val came = device.wait(Until.hasObject(own("title").text(app.getString(R.string.home_title))), START)
        run.sendStatus(2, Bundle().apply { putLong("start", SystemClock.uptimeMillis() - began) })
        assertTrue(came, "the start screen came")
    }

    protected fun UiObject2.texts(): List<String> = listOfNotNull(text) + children.flatMap { it.texts() }

    protected fun picture(name: String) {
        device.waitForIdle()
        val shot = assertNotNull(run.uiAutomation.takeScreenshot(), "a picture of the screen")
        File(pictures, "$name.png").outputStream().use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    protected fun shell(command: String) = ParcelFileDescriptor.AutoCloseInputStream(run.uiAutomation.executeShellCommand(command)).use { it.readBytes() }

    protected companion object {
        const val SYSTEM = "com.android.systemui"

        /** A link that a wallet without an anchor refuses before it fetches anything. */
        const val NOBODYS = "haip-vp://authorize?client_id=a&request_uri=https%3A%2F%2Fa.example"
        const val WAIT = 20_000L
        const val START = 60_000L
    }
}
