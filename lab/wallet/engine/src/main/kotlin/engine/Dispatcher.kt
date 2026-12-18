// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.EcSignature
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.MlDsaSignature
import org.multipaz.crypto.PublicKey
import org.multipaz.securearea.CreateKeySettings
import org.multipaz.securearea.software.SoftwareSecureArea
import org.multipaz.storage.Storage
import org.multipaz.storage.ephemeral.EphemeralStorage
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url

enum class Format { JWS, COSE_SIGN1 }

/** The refusal a missing ML-DSA-65 provider gets: named, and never a fallback to another algorithm. */
const val MLDSA_UNAVAILABLE = "ML-DSA-65 unavailable: refused, no fallback"

/** Pure ML-DSA over the signing input with an empty context (FIPS 204 Algorithm 2; RFC 9964 section 5). */
private val EMPTY_CONTEXT = ByteArray(0)

/** Header parameter keys of COSE_Sign1 (RFC 9052 section 3.1). */
private const val LABEL_ALG = 1L
private const val LABEL_CRIT = 2L

/** The COSE_Sign1 tag (RFC 9052 section 4.2). */
private const val TAG_COSE_SIGN1 = 18L

/** Slice 1 keeps keys in memory only: nothing is written to disk (item h). */
fun engineStorage(): Storage = EphemeralStorage()

fun mlDsaAvailable(): Boolean = Algorithm.ML_DSA_65 in Crypto.supportedMlDsaAlgorithms

/**
 * One dispatcher for both formats and both algorithms. The key decides the row (door 7.3); the
 * header is written from the row; on verify the header's label must equal the key's row before
 * any signature is checked. Keys live in Multipaz's SoftwareSecureArea.
 */
class Dispatcher private constructor(private val secureArea: SoftwareSecureArea) {
    private val retired = mutableSetOf<String>()

    companion object {
        suspend fun create(storage: Storage = engineStorage()): Dispatcher =
            Dispatcher(SoftwareSecureArea.create(storage))
    }

    /** A new key of the named row, in the secure area; its alias. */
    suspend fun newKey(rowName: String): String {
        val row = Algorithms.named(rowName)
        requireProvider(row)
        return secureArea.createKey(null, CreateKeySettings(algorithm = row.keyAlgorithm)).alias
    }

    suspend fun publicKey(alias: String): PublicKey = secureArea.getKeyInfo(alias).publicKey

    /** Marks a key retired: it signs nothing from now on. */
    fun retire(alias: String) {
        retired += alias
    }

    /** Signs [payload] in [format] with the key [alias]; the row comes from the key. */
    suspend fun sign(format: Format, payload: ByteArray, alias: String): ByteArray {
        if (alias in retired) throw Refused("key_retired", "key $alias is retired; it signs nothing")
        val row = Algorithms.forKeyAlgorithm(secureArea.getKeyInfo(alias).algorithm)
        requireProvider(row)
        return when (format) {
            Format.JWS -> {
                val header = buildJsonObject { put("alg", row.jose) }.toString().encodeToByteArray().toBase64Url()
                val body = payload.toBase64Url()
                val input = "$header.$body".encodeToByteArray()
                val signature = secureArea.sign(alias, input).toCoseEncoded().toBase64Url()
                "$header.$body.$signature".encodeToByteArray()
            }
            Format.COSE_SIGN1 -> {
                val protected = Cbor.encode(buildCborMap { put(LABEL_ALG, row.cose.toLong()) })
                val signature = secureArea.sign(alias, sigStructure(protected, payload)).toCoseEncoded()
                Cbor.encode(Tagged(TAG_COSE_SIGN1, buildCborArray {
                    add(protected)
                    add(buildCborMap { })
                    add(payload)
                    add(signature)
                }))
            }
        }
    }

    /** The payload of [bytes] if it verifies under [key] in [format] under [profile]; otherwise Refused. */
    suspend fun verify(format: Format, bytes: ByteArray, key: PublicKey, profile: Profile): ByteArray =
        verifyWith(format, bytes, key, profile)
}

private fun requireProvider(row: Row) {
    if (row.keyAlgorithm == Algorithm.ML_DSA_65 && !mlDsaAvailable()) {
        throw Refused("mldsa_unavailable", MLDSA_UNAVAILABLE)
    }
}

/** RFC 9052 section 4.4 Sig_structure for a COSE_Sign1, external_aad empty. */
fun sigStructure(protected: ByteArray, payload: ByteArray): ByteArray =
    Cbor.encode(buildCborArray {
        add("Signature1")
        add(protected)
        add(ByteArray(0))
        add(payload)
    })

/**
 * Verification for any public key, the dispatcher's keys or an outside vector's: the key's row,
 * the profile, the header's label against the row, then the signature.
 */
suspend fun verifyWith(format: Format, bytes: ByteArray, key: PublicKey, profile: Profile): ByteArray {
    val row = Algorithms.forKey(key)
    if (profile !in row.profiles) {
        throw Refused("profile_refused", "${row.name} is not admitted by the $profile profile")
    }
    val (signed, signature, payload) = when (format) {
        Format.JWS -> parseJws(bytes, row)
        Format.COSE_SIGN1 -> parseCoseSign1(bytes, row)
    }
    checkSignature(row, key, signed, signature)
    return payload
}

private data class Parsed(val signed: ByteArray, val signature: ByteArray, val payload: ByteArray)

private fun parseJws(bytes: ByteArray, row: Row): Parsed {
    val parts = bytes.decodeToString().split(".")
    if (parts.size != 3) throw Refused("parse", "a JWS compact serialization has three parts, this has ${parts.size}")
    val (headerB64, bodyB64, signatureB64) = parts
    val header = try {
        Json.parseToJsonElement(headerB64.fromBase64Url().decodeToString()) as? JsonObject
    } catch (e: Exception) {
        throw Refused("parse", "the JWS header: ${e.message}")
    } ?: throw Refused("parse", "the JWS header is not a JSON object")
    if ("crit" in header) throw Refused("crit_unsupported", "the JWS header names crit")
    val alg = (header["alg"] as? JsonPrimitive)?.takeIf { it.isString }?.content
    if (alg != row.jose) throw Refused("label", "the JWS header says alg $alg, the key is ${row.name} (${row.jose})")
    return try {
        Parsed("$headerB64.$bodyB64".encodeToByteArray(), signatureB64.fromBase64Url(), bodyB64.fromBase64Url())
    } catch (e: Exception) {
        throw Refused("parse", "the JWS payload or signature: ${e.message}")
    }
}

private fun parseCoseSign1(bytes: ByteArray, row: Row): Parsed {
    val item: DataItem = try {
        Cbor.decode(bytes)
    } catch (e: Exception) {
        throw Refused("parse", "the COSE_Sign1 is not CBOR: ${e.message}")
    }
    val array = (if (item is Tagged && item.tagNumber == TAG_COSE_SIGN1) item.taggedItem else item) as? CborArray
        ?: throw Refused("parse", "a COSE_Sign1 is an array")
    if (array.items.size != 4) throw Refused("parse", "a COSE_Sign1 has four members, this has ${array.items.size}")
    val (protectedItem, unprotectedItem, payloadItem, signatureItem) = array.items
    val protected = (protectedItem as? Bstr)?.value ?: throw Refused("parse", "the protected header is not a byte string")
    val protectedMap = try {
        (Cbor.decode(protected) as? CborMap)?.items
    } catch (e: Exception) {
        throw Refused("parse", "the protected header: ${e.message}")
    } ?: throw Refused("parse", "the protected header is not a map")
    val unprotected = (unprotectedItem as? CborMap)?.items ?: throw Refused("parse", "the unprotected header is not a map")
    if (protectedMap.keys.any { it.isLabel(LABEL_CRIT) }) throw Refused("crit_unsupported", "the COSE_Sign1 names crit")
    if (unprotected.keys.any { it.isLabel(LABEL_ALG) }) throw Refused("label", "alg in the unprotected header")
    val alg = protectedMap.entries.firstOrNull { it.key.isLabel(LABEL_ALG) }?.value?.let {
        try { it.asNumber } catch (e: Exception) { null }
    }
    if (alg != row.cose.toLong()) throw Refused("label", "the COSE_Sign1 says alg $alg, the key is ${row.name} (${row.cose})")
    val payload = (payloadItem as? Bstr)?.value ?: throw Refused("parse", "the payload is not a byte string (detached is not read)")
    val signature = (signatureItem as? Bstr)?.value ?: throw Refused("parse", "the signature is not a byte string")
    return Parsed(sigStructure(protected, payload), signature, payload)
}

private fun DataItem.isLabel(label: Long): Boolean = try { asNumber == label } catch (e: Exception) { false }

private suspend fun checkSignature(row: Row, key: PublicKey, signed: ByteArray, signature: ByteArray) {
    requireProvider(row)
    try {
        when (key) {
            is EcPublicKey -> {
                if (signature.size != 64) throw Refused("signature", "an ES256 signature is 64 bytes, this is ${signature.size}")
                Crypto.checkSignature(key, signed, row.keyAlgorithm, EcSignature.fromCoseEncoded(signature))
            }
            is MlDsaPublicKey ->
                Crypto.checkSignature(key, signed, row.keyAlgorithm, MlDsaSignature(signature), EMPTY_CONTEXT)
            else -> throw Refused("key_unsupported", "no signature check for ${key::class.simpleName}")
        }
    } catch (e: Refused) {
        throw e
    } catch (e: Exception) {
        throw Refused("signature", "the signature does not verify under the key (${e::class.simpleName}: ${e.message})")
    }
}
