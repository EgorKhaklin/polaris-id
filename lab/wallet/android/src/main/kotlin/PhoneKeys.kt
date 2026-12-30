// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import engine.Refused
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.PublicKey
import org.multipaz.crypto.Signature
import org.multipaz.prompt.Reason
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.KeyAttestation
import org.multipaz.securearea.KeyInfo
import org.multipaz.securearea.KeyUnlockData
import org.multipaz.securearea.SecureArea
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.ProviderException
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Asks the person at the phone to unlock one signature: with the phone's PIN, pattern or password, and with a finger or a
 * face too if that is let in. It travels with the coroutine that carries out the person's yes, so a key can ask only on the
 * screen that got it.
 */
abstract class Unlock : AbstractCoroutineContextElement(Unlock) {
    abstract suspend fun unlock(locked: java.security.Signature, finger: Boolean): java.security.Signature

    companion object Key : CoroutineContext.Key<Unlock>
}

/**
 * The holder keys, in the phone's key store. The key store itself lets a key make one signature for one unlock,
 * so no path through this app signs without the person. A private key never leaves the key store.
 */
class PhoneKeys : SecureArea {
    private val store = KeyStore.getInstance(PROVIDER).apply { load(null) }

    init {
        // The credentials live in memory for now, so a key of an earlier run belongs to nothing.
        for (alias in store.aliases().toList()) if (alias.startsWith(PREFIX)) store.deleteEntry(alias)
    }

    /**
     * Whether a finger or a face opens a key too. It is off until the person turns it on, and a key made while it is off never
     * opens to a finger: the key store holds it to that. A key cannot be changed, so one that was made while it was on is held
     * back by the prompt once it is off, also after the person turns it on again.
     */
    var finger: Boolean
        get() = opened != null
        set(on) { opened = if (on) opened ?: ConcurrentHashMap.newKeySet<String>() else null }

    /** The keys made since the person turned it on. There are none while it is off. */
    @Volatile private var opened: MutableSet<String>? = null

    override val identifier = "phone"
    override val displayName = "This phone's key store"
    override val supportedAlgorithms = listOf(Algorithm.ESP256)

    override suspend fun createKey(alias: String?, createKeySettings: CreateKeySettings): KeyInfo {
        require(createKeySettings.algorithm == Algorithm.ESP256) { "the phone's keys are P-256" }
        val name = PREFIX + (alias ?: UUID.randomUUID())
        val since = opened
        val spec = KeyGenParameterSpec.Builder(name, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL or if (since != null) KeyProperties.AUTH_BIOMETRIC_STRONG else 0)
            .setUnlockedDeviceRequired(true)
            .build()
        try {
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER).apply { initialize(spec) }.generateKeyPair()
        } catch (e: GeneralSecurityException) {
            throw noKey(e)
        } catch (e: ProviderException) {
            throw noKey(e)
        }
        since?.add(name)
        return getKeyInfo(name)
    }

    override suspend fun sign(alias: String, dataToSign: ByteArray, unlockReason: Reason): Signature {
        val person = currentCoroutineContext()[Unlock] ?: throw Refused("unlock_refused", "nobody is asked at the phone")
        val key = store.getKey(alias, null) as? PrivateKey ?: throw IllegalArgumentException("no such key")
        try {
            val locked = java.security.Signature.getInstance("SHA256withECDSA")
            locked.initSign(key)
            val signature = person.unlock(locked, opened?.contains(alias) == true)
            signature.update(dataToSign)
            return EcSignature.fromDerEncoded(EcCurve.P256.bitSize, signature.sign())
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw Refused("key_retired", "the phone's screen lock was removed, and the key went with it")
        } catch (e: GeneralSecurityException) {
            throw Refused("unlock_refused", "the key store did not sign: ${e.javaClass.simpleName}")
        }
    }

    override suspend fun getKeyInfo(alias: String): KeyInfo {
        val public = store.getCertificate(alias)?.publicKey as? ECPublicKey ?: throw IllegalArgumentException("no such key")
        val key = EcPublicKeyDoubleCoordinate(EcCurve.P256, public.w.affineX.bytes32(), public.w.affineY.bytes32())
        return PhoneKey(alias, key, KeyAttestation(key, null))
    }

    override suspend fun deleteKey(alias: String) = store.deleteEntry(alias)
    override suspend fun getKeyInvalidated(alias: String) = !store.containsAlias(alias)

    override suspend fun keyAgreement(alias: String, otherKey: EcPublicKey, unlockReason: Reason) =
        throw UnsupportedOperationException("a holder key only signs")

    override suspend fun unlockKey(alias: String, unlockReason: Reason): List<KeyUnlockData> =
        throw UnsupportedOperationException("a key is unlocked for one signature, when it signs")

    private class PhoneKey(alias: String, key: PublicKey, attestation: KeyAttestation) : KeyInfo(alias, Algorithm.ESP256, key, attestation)

    private fun noKey(cause: Exception) = Refused("no_screen_lock", "the phone made no key (${cause.javaClass.simpleName}); it needs a screen lock")

    private fun BigInteger.bytes32(): ByteArray {
        val bytes = toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - bytes.size) + bytes
    }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
        const val PREFIX = "holder-"
    }
}

/** The system's own prompt. What it reads of the person stays with the system. The app takes the unlocked signature, or a no. */
class PhonePrompt(private val activity: Activity) : Unlock() {
    override suspend fun unlock(locked: java.security.Signature, finger: Boolean): java.security.Signature =
        ask(R.string.unlock_title, R.string.unlock_subtitle, finger, BiometricPrompt.CryptoObject(locked)) ?: throw stopped()

    /** Asks for the phone's PIN, pattern or password itself: what lets a finger in is never a finger. */
    suspend fun pin() {
        ask(R.string.finger_ask, R.string.finger_ask_note, finger = false, null)
    }

    /** The unlocked signature and nothing else: the system's result says how the person unlocked too, and that stays here. */
    private suspend fun ask(title: Int, note: Int, finger: Boolean, locked: BiometricPrompt.CryptoObject?) = withContext(Dispatchers.Main) {
        suspendCancellableCoroutine<java.security.Signature?> { waiting ->
            val cancel = CancellationSignal()
            waiting.invokeOnCancellation { cancel.cancel() }
            val prompt = BiometricPrompt.Builder(activity)
                .setTitle(activity.getString(title))
                .setSubtitle(activity.getString(note))
                .setAllowedAuthenticators(Authenticators.DEVICE_CREDENTIAL or if (finger) Authenticators.BIOMETRIC_STRONG else 0)
                .build()
            val told = object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (waiting.isActive) waiting.resume(result.cryptoObject?.signature)
                }

                override fun onAuthenticationError(code: Int, text: CharSequence?) {
                    if (waiting.isActive) waiting.resumeWithException(stopped())
                }
            }
            if (locked == null) prompt.authenticate(cancel, activity.mainExecutor, told) else prompt.authenticate(locked, cancel, activity.mainExecutor, told)
        }
    }

    private fun stopped() = Refused("unlock_refused", "the person did not unlock the key")
}
