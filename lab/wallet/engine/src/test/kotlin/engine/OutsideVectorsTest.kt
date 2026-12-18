// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.coroutines.runBlocking
import kotlinx.io.bytestring.ByteString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.Tstr
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKeyDoubleCoordinate
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PublicKey
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Item (e), the dispatcher's half: its own verify reads three outside vectors, RFC 7515 A.3 (ES256
 * JWS), RFC 9052 C.2.1 (ES256 COSE_Sign1) and RFC 9964's ML-DSA-65 COSE example, and refuses each
 * with one signature byte changed. Each refusal carries its twin: the change undone gives back the
 * vector byte for byte, and it is accepted.
 */
class OutsideVectorsTest {
    private val vectors: JsonObject =
        Json.parseToJsonElement(javaClass.getResource("/outside-vectors.json")!!.readText()).jsonObject

    private fun hex(s: String): ByteArray = s.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun String.field(name: String): String = vectors[this]!!.jsonObject[name]!!.jsonPrimitive.content

    private fun accepts(format: Format, bytes: ByteArray, key: PublicKey, payload: ByteArray) = runBlocking {
        assertContentEquals(payload, verifyWith(format, bytes, key, Profile.LAB))
    }

    private fun flip(bytes: ByteArray, at: Int): ByteArray = bytes.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }

    /** The compact JWS with byte [at] of its decoded signature flipped; applied twice, the JWS itself. */
    private fun flipJwsSignature(jws: ByteArray, at: Int): ByteArray {
        val (h, p, s) = jws.decodeToString().split(".")
        return "$h.$p.${flip(s.fromBase64Url(), at).toBase64Url()}".encodeToByteArray()
    }

    /**
     * [change], one change that undoes itself, applied to [genuine] is refused at the signature; its
     * twin, the change applied again, gives back [genuine] byte for byte and is accepted.
     */
    private fun refusesOneChangeAndAcceptsItsTwin(
        format: Format, genuine: ByteArray, change: (ByteArray) -> ByteArray, key: PublicKey, payload: ByteArray,
    ) = runBlocking {
        val changed = change(genuine)
        val refusal = assertFailsWith<Refused> { verifyWith(format, changed, key, Profile.LAB) }
        assertEquals("signature", refusal.code, refusal.message)
        val twin = change(changed)
        assertContentEquals(genuine, twin)
        assertContentEquals(payload, verifyWith(format, twin, key, Profile.LAB))
    }

    @Test
    fun rfc7515AppendixA3() {
        val key = PublicKey.fromJwk(vectors["rfc7515_a3"]!!.jsonObject["jwk"]!!.jsonObject)
        val jws = "rfc7515_a3".field("jws").encodeToByteArray()
        val payload = "rfc7515_a3".field("payload_b64u").fromBase64Url()
        accepts(Format.JWS, jws, key, payload)
        refusesOneChangeAndAcceptsItsTwin(Format.JWS, jws, { flipJwsSignature(it, 10) }, key, payload)
    }

    @Test
    fun rfc9052AppendixC21() {
        val key = EcPublicKeyDoubleCoordinate(EcCurve.P256, hex("rfc9052_c21".field("x_hex")), hex("rfc9052_c21".field("y_hex")))
        val sign1 = hex("rfc9052_c21".field("sign1_hex"))
        val payload = hex("rfc9052_c21".field("payload_hex"))
        accepts(Format.COSE_SIGN1, sign1, key, payload)
        refusesOneChangeAndAcceptsItsTwin(Format.COSE_SIGN1, sign1, { flip(it, it.size - 5) }, key, payload)
    }

    @Test
    fun rfc9964MlDsa65Cose() {
        val path = property("engine.rfc9964")
        val vector = Json.parseToJsonElement(File(path).readText()).jsonObject
        assertEquals("ML-DSA-65", vector["algorithm"]!!.jsonPrimitive.content)
        val key = MlDsaPublicKey(Algorithm.ML_DSA_65, ByteString(hex(vector["raw_public_key"]!!.jsonPrimitive.content)))
        val sign1 = hex(vector["sign1"]!!.jsonPrimitive.content)
        // The vector's own statement of what was signed: the payload, last member of its Sig_structure.
        val toBeSigned = (Cbor.decode(hex(vector["raw_to_be_signed"]!!.jsonPrimitive.content)) as CborArray).items
        assertEquals("Signature1", (toBeSigned[0] as Tstr).value)
        val payload = runBlocking { verifyWith(Format.COSE_SIGN1, sign1, key, Profile.LAB) }
        assertContentEquals((toBeSigned[3] as Bstr).value, payload)
        refusesOneChangeAndAcceptsItsTwin(Format.COSE_SIGN1, sign1, { flip(it, it.size - 7) }, key, payload)
    }
}
