// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import engine.Refused
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** What both ways in share: the window, the screens, the unlock and the one request being shown. */
abstract class RequestActivity : Activity() {
    private val scope = MainScope()
    private lateinit var screens: Screens
    protected val wallet get() = (application as WalletApp).wallet
    protected var current: Presentation? = null
        private set

    /** The screen on display. */
    private var shown: Screen? = null

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        // No other app draws over these screens, and a finished build keeps them out of screenshots and the list of recent apps.
        window.setHideOverlayWindows(true)
        if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        screens = Screens(this)
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    protected fun begin(picked: Set<String>? = null, open: suspend Presentation.() -> Unit) {
        val presentation = Presentation(wallet, PhonePrompt(this), picked, ::show)
        current = presentation
        scope.launch { presentation.open() }
    }

    /** The person is done with the request. [next] is the address the verifier sends them to, if they chose to go. */
    protected abstract fun leave(next: String? = null)

    protected open fun show(screen: Screen) {
        shown = screen
        screens.show(screen, actions)
    }

    private val actions = object : Screens.Actions {
        override fun share(digest: String) = act { it.share(digest) }
        override fun decline() = act { it.decline() }

        override fun close() {
            val asked = current
            scope.launch {
                asked?.close()
                // A new link may have come while the one who asked was being told.
                if (current === asked) over(null)
            }
        }

        override fun goOn(address: String) = over(address)

        override fun finger(on: Boolean) {
            scope.launch {
                try {
                    PhonePrompt(this@RequestActivity).pin()
                    wallet.finger = on
                } catch (_: Refused) {
                    // Not confirmed: it stays as it was.
                }
                turned()
            }
        }

        override fun pages(on: Boolean) {
            scope.launch {
                wallet.pages(on)
                turned()
            }
        }
    }

    /** The list says anew how the switches stand. A link may have come meanwhile, and what it brought to the screen stays. */
    private fun turned() {
        if (shown is Screen.Home) leave()
    }

    private fun over(next: String?) {
        current = null
        leave(next)
    }

    private fun act(step: suspend (Presentation) -> Unit) {
        val presentation = current ?: return
        scope.launch { step(presentation) }
    }
}
