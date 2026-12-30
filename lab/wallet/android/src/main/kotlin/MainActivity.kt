// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle

/**
 * The IDs on this phone, and a verifier's link. A second link that arrives while the person decides is dropped, so nothing
 * changes under their finger. Once a request has ended, a new link takes its place, closed or not.
 */
class MainActivity : RequestActivity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        // An activity the system brings back, or the person from the list of recent apps, gets its old intent again. That
        // request is over.
        val again = state != null || intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (again) home() else handle(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent) {
        val url = intent.takeIf { it.action == Intent.ACTION_VIEW }?.dataString
        current?.let { if (url == null || !it.ended) return }
        if (url == null) return home()
        if (wallet.setup.anchors.isEmpty()) return show(Screen.Refusal("no_anchor", null))
        begin { open(url) }
    }

    override fun leave(next: String?) {
        home()
        if (next == null) return
        try {
            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(next)).addCategory(Intent.CATEGORY_BROWSABLE))
        } catch (_: ActivityNotFoundException) {
            // No browser on this phone: the person stays here.
        }
    }

    private fun home() = show(Screen.Home(wallet.held().map { it.type }, wallet.finger, wallet.pages))
}
