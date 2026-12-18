// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborArray
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * Item (a): one dispatcher, two formats, two algorithms; the key decides the row. Every refusal here
 * carries its accepted twin in the same test (the change undone gives back the genuine output byte
 * for byte, and it verifies), and every accepted output carries a negative twin that is refused.
 */
class DispatcherTest {
    private val payload = "a payload for the dispatcher".encodeToByteArray()

    private fun flipFirst(bytes: ByteArray): ByteArray = bytes.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }

    /** The JWS with one base64url part's bytes edited, the other parts untouched. */
    private fun editJws(signed: ByteArray, part: Int, edit: (ByteArray) -> ByteArray): ByteArray {
        val parts = signed.decodeToString().split(".").toMutableList()
        parts[part] = edit(parts[part].fromBase64Url()).toBase64Url()
        return parts.joinToString(".").encodeToByteArray()
    }

    /** The COSE_Sign1 with one member's bytes edited, the other members untouched. */
    private fun editCose(signed: ByteArray, member: Int, edit: (ByteArray) -> ByteArray): ByteArray {
        val items = coseArray(signed).toMutableList()
        items[member] = Bstr(edit((items[member] as Bstr).value))
        return Cbor.encode(Tagged(18, buildCborArray { items.forEach { add(it) } }))
    }

    /** [genuine]'s signature with its first byte flipped; applied twice, [genuine] itself. */
    private fun flipSignature(format: Format, genuine: ByteArray): ByteArray =
        if (format == Format.JWS) editJws(genuine, 2, ::flipFirst) else editCose(genuine, 3, ::flipFirst)

    private fun jwsHeader(signed: ByteArray): JsonObject =
        Json.parseToJsonElement(signed.decodeToString().split(".")[0].fromBase64Url().decodeToString()) as JsonObject

    private fun coseArray(signed: ByteArray): List<org.multipaz.cbor.DataItem> =
        ((Cbor.decode(signed) as Tagged).taggedItem as CborArray).items

    private fun coseAlg(signed: ByteArray): Long =
        (Cbor.decode((coseArray(signed)[0] as Bstr).value) as CborMap).items.entries.single().value.asNumber

    /** A JWS with its header replaced by one naming [alg]; payload and signature unchanged. */
    private fun relabelJws(signed: ByteArray, alg: String): ByteArray {
        val (_, body, signature) = signed.decodeToString().split(".")
        val header = """{"alg":"$alg"}""".encodeToByteArray().toBase64Url()
        return "$header.$body.$signature".encodeToByteArray()
    }

    /** A COSE_Sign1 with its protected header replaced by one naming [alg]; the rest unchanged. */
    private fun relabelCose(signed: ByteArray, alg: Long): ByteArray {
        val items = coseArray(signed)
        return Cbor.encode(Tagged(18, buildCborArray {
            add(Cbor.encode(buildCborMap { put(1L, alg) }))
            add(items[1])
            add(items[2])
            add(items[3])
        }))
    }

    @Test
    fun eachFormatRoundTripsUnderEachAlgorithmWithTheHeaderFromTheRow() = runBlocking {
        val dispatcher = Dispatcher.create()
        for (row in Algorithms.ROWS) {
            val alias = dispatcher.newKey(row.name)
            val key = dispatcher.publicKey(alias)
            val jws = dispatcher.sign(Format.JWS, payload, alias)
            assertEquals(row.jose, jwsHeader(jws)["alg"]!!.jsonPrimitive.content, "the JWS header of ${row.name}")
            assertContentEquals(payload, dispatcher.verify(Format.JWS, jws, key, Profile.LAB))
            val cose = dispatcher.sign(Format.COSE_SIGN1, payload, alias)
            assertEquals(row.cose.toLong(), coseAlg(cose), "the COSE alg of ${row.name}")
            assertContentEquals(payload, dispatcher.verify(Format.COSE_SIGN1, cose, key, Profile.LAB))
            // Each accepted output's negative twin: its signature's first byte flipped, refused.
            for ((format, genuine) in listOf(Format.JWS to jws, Format.COSE_SIGN1 to cose)) {
                val refusal = assertFailsWith<Refused> { dispatcher.verify(format, flipSignature(format, genuine), key, Profile.LAB) }
                assertEquals("signature", refusal.code, "${row.name} $format: ${refusal.message}")
            }
        }
    }

    /** A refused case and its twin: [undone] is the case's change undone on [changed]. */
    private class Twin(val format: Format, val genuine: ByteArray, val changed: ByteArray, val undone: ByteArray)

    @Test
    fun aSignatureRelabeledToTheOtherAlgorithmIsRefusedAtTheLabel() = runBlocking {
        val dispatcher = Dispatcher.create()
        val es = dispatcher.newKey("ES256")
        val ml = dispatcher.newKey("ML-DSA-65")
        for ((alias, other) in listOf(es to ml, ml to es)) {
            val key = dispatcher.publicKey(alias)
            val own = Algorithms.forKey(key)
            val otherRow = Algorithms.forKey(dispatcher.publicKey(other))
            val jws = dispatcher.sign(Format.JWS, payload, alias)
            val cose = dispatcher.sign(Format.COSE_SIGN1, payload, alias)
            // An ES256 key's signature labeled ML-DSA-65 (-49), and the converse; each twin, the
            // label put back, is the genuine output byte for byte and verifies.
            val relabeledJws = relabelJws(jws, otherRow.jose)
            val relabeledCose = relabelCose(cose, otherRow.cose.toLong())
            for (t in listOf(
                Twin(Format.JWS, jws, relabeledJws, relabelJws(relabeledJws, own.jose)),
                Twin(Format.COSE_SIGN1, cose, relabeledCose, relabelCose(relabeledCose, own.cose.toLong())),
            )) {
                val refusal = assertFailsWith<Refused> { dispatcher.verify(t.format, t.changed, key, Profile.LAB) }
                assertEquals("label", refusal.code, "${t.format} of ${own.name} labeled ${otherRow.name}: ${refusal.message}")
                assertContentEquals(t.genuine, t.undone, "${t.format}: the twin is the genuine output")
                assertContentEquals(payload, dispatcher.verify(t.format, t.undone, key, Profile.LAB))
            }
            // A genuine output presented under the other algorithm's key, refused; its twin, the
            // same bytes under the signer's own key, verifies.
            for ((format, genuine) in listOf(Format.JWS to jws, Format.COSE_SIGN1 to cose)) {
                val refusal = assertFailsWith<Refused> { dispatcher.verify(format, genuine, dispatcher.publicKey(other), Profile.LAB) }
                assertEquals("label", refusal.code, "$format of ${own.name} under ${otherRow.name}: ${refusal.message}")
                assertContentEquals(payload, dispatcher.verify(format, genuine, key, Profile.LAB))
            }
        }
    }

    @Test
    fun aRetiredKeySignsNothing() = runBlocking {
        val dispatcher = Dispatcher.create()
        for (row in Algorithms.ROWS) {
            val alias = dispatcher.newKey(row.name)
            val sibling = dispatcher.newKey(row.name)
            // The accepted twins: the key signs before it is retired, and a key of the same row that
            // is not retired signs after it is; both outputs verify.
            for (format in Format.entries) {
                val before = dispatcher.sign(format, payload, alias)
                assertContentEquals(payload, dispatcher.verify(format, before, dispatcher.publicKey(alias), Profile.LAB))
            }
            dispatcher.retire(alias)
            for (format in Format.entries) {
                val refusal = assertFailsWith<Refused> { dispatcher.sign(format, payload, alias) }
                assertEquals("key_retired", refusal.code)
                val after = dispatcher.sign(format, payload, sibling)
                assertContentEquals(payload, dispatcher.verify(format, after, dispatcher.publicKey(sibling), Profile.LAB))
            }
        }
    }

    @Test
    fun aChangedSignatureOrPayloadIsRefusedAtTheSignature() = runBlocking {
        val dispatcher = Dispatcher.create()
        for (row in Algorithms.ROWS) {
            val alias = dispatcher.newKey(row.name)
            val key = dispatcher.publicKey(alias)
            for (format in Format.entries) {
                val genuine = dispatcher.sign(format, payload, alias)
                // The signature's first byte, then the payload's: each one change, refused at the
                // signature; each twin, the byte flipped back, is the genuine output and verifies.
                val members = if (format == Format.JWS) listOf(2, 1) else listOf(3, 2)
                for (member in members) {
                    val change = { b: ByteArray ->
                        if (format == Format.JWS) editJws(b, member, ::flipFirst) else editCose(b, member, ::flipFirst)
                    }
                    val changed = change(genuine)
                    val refusal = assertFailsWith<Refused> { dispatcher.verify(format, changed, key, Profile.LAB) }
                    assertEquals("signature", refusal.code, "${row.name} $format member $member: ${refusal.message}")
                    val twin = change(changed)
                    assertContentEquals(genuine, twin, "${row.name} $format member $member: the twin is the genuine output")
                    assertContentEquals(payload, dispatcher.verify(format, twin, key, Profile.LAB))
                }
            }
        }
    }
}
