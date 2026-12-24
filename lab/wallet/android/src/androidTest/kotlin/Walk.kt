// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.graphics.Bitmap
import android.os.ParcelFileDescriptor
import androidx.credentials.registry.provider.digitalcredentials.DigitalCredentialEntry
import androidx.test.platform.app.InstrumentationRegistry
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
import org.junit.After
import org.junit.Before
import java.io.File
import kotlin.test.assertContains
import kotlin.test.assertNotNull

/** A service that keeps for the test what it was given, last first. [takes] is whether it does what it is asked. */
class Told(var takes: Boolean = true) : Service {
    val given = ArrayDeque<List<DigitalCredentialEntry>>()
    override suspend fun register(entries: List<DigitalCredentialEntry>) = takes.also { if (it) given.addFirst(entries) }
    override suspend fun clear() = takes.also { if (it) given.addFirst(emptyList()) }
}

/** The steps every walk is made of: a wallet with test IDs, and what a person does with the phone. */
abstract class Walk {
    protected val run = InstrumentationRegistry.getInstrumentation()
    protected val app = run.targetContext.applicationContext as WalletApp
    protected val device = UiDevice.getInstance(run)
    protected val pin: String get() = assertNotNull(InstrumentationRegistry.getArguments().getString("pin"), "walk.sh hands over the PIN")
    protected val pictures = File(app.getExternalFilesDir(null), "walk").apply { mkdirs() }

    @Before
    fun wake() {
        device.wakeUp()
        shell("wm dismiss-keyguard")
    }

    @After
    fun leave() {
        device.pressHome()
    }

    /** A wallet with two test IDs, whose keys are in this phone's key store, and the verifier as its network. */
    protected fun hold(exchange: Exchange, callers: Callers = Callers(), registry: Registry = app.registry): PhoneWallet {
        val wallet = PhoneWallet(registry, exchange.setup, exchange, callers)
        runBlocking {
            val (id, idKey) = wallet.begin("dc+sd-jwt", PID_TYPE)
            wallet.finish(id, issueSdJwt(PID_TYPE, idKey, PID_CLAIMS))
            val (license, licenseKey) = wallet.begin("mso_mdoc", MDL_TYPE)
            wallet.finish(license, issueMdoc(MDL_TYPE, licenseKey, MDL_ELEMENTS))
        }
        app.wallet = wallet
        return wallet
    }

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
        val field = assertNotNull(prompt(), "the phone asks for the unlock")
        before()
        field.text = pin
        device.pressEnter()
    }

    // ------------------------------------------------------------------ the phone

    protected fun own(id: String): BySelector = By.res(app.packageName, id)

    /** The PIN field of the system's prompt, which is another process's window. */
    protected fun prompt(): UiObject2? = device.wait(Until.findObject(By.pkg("com.android.systemui").clazz("android.widget.EditText")), WAIT)

    protected fun press(id: String) = assertNotNull(device.wait(Until.findObject(own(id)), WAIT), "the button $id").click()

    protected fun shows(id: String, words: Int, vararg parts: Any) {
        val text = app.getString(words, *parts)
        assertNotNull(device.wait(Until.findObject(own(id).text(text)), WAIT), "the screen says: $text")
    }

    protected fun UiObject2.texts(): List<String> = listOfNotNull(text) + children.flatMap { it.texts() }

    protected fun picture(name: String) {
        device.waitForIdle()
        val shot = assertNotNull(run.uiAutomation.takeScreenshot(), "a picture of the screen")
        File(pictures, "$name.png").outputStream().use { shot.compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    protected fun shell(command: String) = ParcelFileDescriptor.AutoCloseInputStream(run.uiAutomation.executeShellCommand(command)).use { it.readBytes() }

    protected companion object {
        const val WAIT = 20_000L
    }
}
