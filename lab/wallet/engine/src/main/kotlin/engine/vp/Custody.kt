// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Algorithms
import engine.Refused
import engine.engineStorage
import engine.sigStructure
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.RawCbor
import org.multipaz.cbor.Simple
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.EcPublicKey
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.SecureArea
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.util.toBase64Url

/**
 * The holder keys, each made for one credential. What a key signs is written here from a grant the
 * holder gave: no function takes bytes to sign.
 */
class Custody(private val area: SecureArea) {
    private val aliases = mutableMapOf<String, String>()

    /** Makes the key for the credential [ref]: its public half. */
    suspend fun newKey(ref: String): EcPublicKey {
        val key = area.createKey(null, CreateKeySettings(algorithm = Algorithms.named("ES256").keyAlgorithm))
        aliases[ref] = key.alias
        return key.ecPublicKey
    }

    /** The key of the credential [ref] signs nothing from now on. */
    fun retire(ref: String) {
        aliases -= ref
    }

    /** The holder's signature over share [number] of what was granted: a KB-JWT, or the COSE_Sign1 of an mdoc's device. */
    suspend fun sign(spent: Spent, number: Int): ByteArray {
        val share = spent.take(number)
        val alias = aliases[share.credential] ?: throw Refused("key_retired", "the credential's key is retired; it signs nothing")
        return if (share.format == Dcql.MDOC) deviceSignature(spent.consented, share, alias) else keyBinding(spent, share, alias)
    }

    /** RFC 9901 section 4.3. */
    private suspend fun keyBinding(spent: Spent, share: Share, alias: String): ByteArray {
        val header = buildJsonObject {
            put("typ", "kb+jwt")
            put("alg", share.holderAlg)
        }
        val claims = buildJsonObject {
            put("iat", spent.at.epochSecond)
            put("aud", when (val to = spent.consented.to) {
                is Destination.Address -> to.clientId
                is Destination.Page -> "origin:${to.origin}"
            })
            put("nonce", spent.consented.nonce)
            put("sd_hash", sha256(share.sdJwt()))
        }
        val input = listOf(header, claims).joinToString(".") { it.toString().encodeToByteArray().toBase64Url() }
        return "$input.${signature(alias, input.encodeToByteArray()).toBase64Url()}".encodeToByteArray()
    }

    /** DeviceAuthentication, ISO/IEC 18013-5 section 9.1.3.4, signed with its payload left out. */
    private suspend fun deviceSignature(consented: Consented, share: Share, alias: String): ByteArray {
        val thumbprint = Thumbprint.ecP256(consented.responseKey.jwk)
        val transcript = when (val to = consented.to) {
            is Destination.Address -> Transcript.sessionTranscriptBytes(to.clientId, consented.nonce, thumbprint, to.responseUri)
            is Destination.Page -> Transcript.pageTranscriptBytes(to.origin, consented.nonce, thumbprint)
        }
        val authentication = Cbor.encode(buildCborArray {
            add("DeviceAuthentication")
            add(RawCbor(transcript))
            add(share.type)
            add(Assembler.NO_DEVICE_NAMES)
        })
        val protected = Cbor.encode(buildCborMap { put(1L, share.holderAlg.content.toLong()) })
        val signed = Cbor.encode(Tagged(Tagged.ENCODED_CBOR, Bstr(authentication)))
        return Cbor.encode(buildCborArray {
            add(protected)
            add(buildCborMap { })
            add(Simple.NULL)
            add(signature(alias, sigStructure(protected, signed)))
        })
    }

    private suspend fun signature(alias: String, input: ByteArray) = area.sign(alias, input).toCoseEncoded()

    companion object {
        suspend fun create() = Custody(SoftwareSecureArea.create(engineStorage()))
    }
}
