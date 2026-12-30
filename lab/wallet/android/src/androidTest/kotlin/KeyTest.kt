// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import engine.vp.PID_TYPE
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
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** What the key store itself holds a holder key to, whatever the app asks for. */
@RunWith(AndroidJUnit4::class)
class KeyTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext

    private fun made(finger: Boolean = false) =
        runBlocking { PhoneKeys().also { it.finger = finger }.createKey(null, CreateKeySettings(algorithm = Algorithm.ESP256)) }

    private fun key(finger: Boolean = false) =
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(made(finger).alias, null) as PrivateKey

    private fun stored(key: PrivateKey) = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)

    @Test
    fun aKeySignsNothingWithoutAnUnlock() {
        val key = key()
        assertFailsWith<Exception>("a signature without an unlock") {
            Signature.getInstance("SHA256withECDSA").run { initSign(key); update(ByteArray(32)); sign() }
        }
    }

    @Test
    fun anUnlockIsForOneSignature() {
        for (finger in listOf(false, true)) {
            val info = stored(key(finger))
            assertTrue(info.isUserAuthenticationRequired, "the key asks for an unlock")
            assertEquals(0, info.userAuthenticationValidityDurationSeconds, "for each signature anew")
        }
    }

    @Test
    fun aNewWalletsKeyOpensToThePinAlone() = assertEquals(KeyProperties.AUTH_DEVICE_CREDENTIAL, stored(key()).userAuthenticationType)

    @Test
    fun aKeyOpensToAFingerOnceThePersonChoseThat() =
        assertEquals(KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL, stored(key(finger = true)).userAuthenticationType)

    /** The key store can vouch for a key, and what it writes then names the ways the key opens. An issuer gets no such paper. */
    @Test
    fun whoIssuesAnIdLearnsNothingOfTheChoice() {
        for (finger in listOf(false, true)) {
            assertNull(made(finger).attestation.certChain, "no word of the key store about the key")
            val wallet = PhoneWallet(Registry(app, Told())).also { it.finger = finger }
            val (_, handed) = runBlocking { wallet.begin("dc+sd-jwt", PID_TYPE) }
            assertEquals(setOf("kty", "crv", "x", "y"), handed.keys, "the public key and nothing beside it")
        }
    }
}
