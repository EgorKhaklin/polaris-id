// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import androidx.credentials.provider.CallingAppInfo
import org.json.JSONArray
import org.json.JSONObject

/** An app, by its package name and the SHA-256 of the certificates it may be signed with. */
class App(val name: String, vararg val certificates: String)

/** Who may hand over a page's request: the phone's credential service, and the one browser whose word on a page's origin counts. */
class Callers(
    val service: App = App("com.google.android.gms", GOOGLE, GOOGLE_SERVICES, GOOGLE_SERVICES_2),
    val browser: App = App("com.android.chrome", GOOGLE),
) {
    /** The page's origin in the word of [caller], or null if that is not the browser, by its name and certificate. */
    fun origin(caller: CallingAppInfo): String? = try {
        caller.getOrigin(browsers)
    } catch (_: IllegalStateException) {
        null
    }

    /** The browser in the form `CallingAppInfo.getOrigin` reads. */
    private val browsers: String get() = JSONObject().put("apps", JSONArray().put(JSONObject().put("type", "android").put("info", JSONObject()
        .put("package_name", browser.name)
        .put("signatures", JSONArray(browser.certificates.map { JSONObject().put("build", "release").put("cert_fingerprint_sha256", it) })),
    ))).toString()

    // From Google's list of apps that may speak for a website:
    // https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json, read on 2026-12-24. It has a fourth certificate for the
    // credential service, 19:75:B2:F1 and so on, which it calls a userdebug one for Chrome. That one is left out.
    private companion object {
        const val GOOGLE = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
        const val GOOGLE_SERVICES = "7C:E8:3C:1B:71:F3:D5:72:FE:D0:4C:8D:40:C5:CB:10:FF:75:E6:D8:7D:9D:F6:FB:D5:3F:04:68:C2:90:50:53"
        const val GOOGLE_SERVICES_2 = "D2:2C:C5:00:29:9F:B2:28:73:A0:1A:01:0D:E1:C8:2F:BE:4D:06:11:19:B9:48:14:DD:30:1D:AB:50:CB:76:78"
    }
}
