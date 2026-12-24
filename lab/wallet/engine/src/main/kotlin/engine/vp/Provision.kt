// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonObject
import org.multipaz.crypto.EcPublicKey

/**
 * The credentials this run holds, in memory. [custody] has the holder keys made for them. A credential is
 * taken only for a key made here; who issued it is the caller's to judge.
 */
class Store(private val custody: Custody, private val onRead: () -> Unit = {}) {
    private class Pending(val format: String, val type: String, val key: EcPublicKey)

    private val pending = mutableMapOf<String, Pending>()
    private val held = mutableListOf<Held>()
    private var made = 0

    /** Makes the holder key for one credential of [type]: its reference and the public key. */
    suspend fun begin(format: String, type: String): Pair<String, JsonObject> {
        if (format != Dcql.SD_JWT && format != Dcql.MDOC) {
            throw Refused("provision_format", "the format is not one this engine holds")
        }
        if (made == Bounds.HELD_CREDENTIALS) {
            throw Refused("provision_format", "this run already made ${Bounds.HELD_CREDENTIALS} holder keys")
        }
        val ref = "credential-${++made}"
        val key = custody.newKey(ref)
        pending[ref] = Pending(format, type, key)
        return ref to key.toJwk()
    }

    fun finish(ref: String, credential: String) {
        val waiting = pending[ref] ?: throw Refused("provision_key_mismatch", "no key waits for a credential by that reference")
        held += if (waiting.format == Dcql.SD_JWT) {
            HeldSdJwt.parse(ref, waiting.type, waiting.key, credential)
        } else {
            HeldMdoc.parse(ref, waiting.type, waiting.key, credential)
        }
        pending -= ref
    }

    /** The one way a request reaches what is held: all of it, or [only] these, by reference. */
    fun read(only: Set<String>? = null): List<Held> {
        onRead()
        return held.filter { only == null || it.ref in only }
    }
}
