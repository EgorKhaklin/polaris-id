// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import org.multipaz.crypto.Algorithm
import org.multipaz.securearea.CreateKeySettings
import java.security.KeyFactory
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** What the key store itself holds a holder key to, whatever the app asks for. */
@RunWith(AndroidJUnit4::class)
class KeyTest {
    private fun key(): PrivateKey {
        val alias = runBlocking { PhoneKeys().createKey(null, CreateKeySettings(algorithm = Algorithm.ESP256)).alias }
        return KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as PrivateKey
    }

    @Test
    fun aKeySignsNothingWithoutAnUnlock() {
        val key = key()
        assertFailsWith<Exception>("a signature without an unlock") {
            Signature.getInstance("SHA256withECDSA").run { initSign(key); update(ByteArray(32)); sign() }
        }
    }

    @Test
    fun anUnlockIsForOneSignature() {
        val key = key()
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        assertTrue(info.isUserAuthenticationRequired, "the key asks for an unlock")
        assertEquals(0, info.userAuthenticationValidityDurationSeconds, "for each signature anew")
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL, info.userAuthenticationType)
    }
}
