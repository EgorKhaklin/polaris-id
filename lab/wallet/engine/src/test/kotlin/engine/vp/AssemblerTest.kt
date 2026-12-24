// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.DynamicTest.dynamicTest
import org.junit.jupiter.api.TestFactory
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tstr
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.util.HexFormat
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * What the assembler builds from a granted view, read by the library's own verifiers (Outside.kt).
 */
class AssemblerTest : CborByHand() {
    /** The answer to a view, and the record it was built from. */
    private class Built(val consented: Consented, text: String) {
        val envelope = Json.parseToJsonElement(text) as JsonObject
        fun answer(id: String): String = (envelope.at("vp_token/$id") as JsonArray).single().text()!!

        /** Every value the view lists for the query [id]. */
        fun listed(id: String): List<JsonElement> {
            val shown = (consented.view.getValue("credentials") as JsonArray).single { it.at("query").text() == id }
            return shown.asked() + listOf("bundled", "always").flatMap { group -> (shown.at(group) as JsonArray).map { it.at("value") } }
        }

        fun asked(id: String) = (consented.view.getValue("credentials") as JsonArray).single { it.at("query").text() == id }.asked()
        private fun JsonElement.asked() = (at("asked") as JsonArray).flatMap { it.at("values") as JsonArray }
    }

    /** Grants the view of [consented] and builds the answer. The inspector accepts every one. */
    private fun Wallet.build(consented: Consented): Built = runBlocking {
        val spent = Spent.Grant(consented, { T0.plusMillis(900) }, { 0 }).spend(consented.digest)
        val text = Assembler.envelope(spent, custody)
        Inspector(consented) { T0 }.check(text)
        Built(consented, text)
    }

    private fun Wallet.build(vararg queries: JsonObject) = build(agreed(store.read(), *queries))

    private fun atoms(value: JsonElement): List<JsonElement> = when (value) {
        is JsonObject -> value.values.flatMap(::atoms)
        is JsonArray -> value.flatMap(::atoms)
        else -> listOf(value)
    }

    private fun List<JsonElement>.sortedText() = flatMap(::atoms).map { it.toString() }.sorted()

    private val wallet = Wallet.full()
    private val names = arrayOf("given_name", "family_name")
    private val pid = askSdJwt("pid", *names.map { arr(it) }.toTypedArray())
    private val mdl = askMdoc("mdl", *names)

    // M-aud, M-nonce, M-sd-hash, M-kb-typ: each leaves the outside verifier or the inspector refusing.
    @Test
    fun anSdJwtForThisRequest() {
        val built = wallet.build(pid)
        val text = built.answer("pid")
        assertEquals(built.listed("pid").sortedText(), readSdJwt(text).sortedText())
        // One thing changed, then changed back.
        val parts = text.split('~')
        val changed = (listOf(parts[0], parts[1].dropLast(1) + (if (parts[1].last() == 'A') 'B' else 'A')) + parts.drop(2)).joinToString("~")
        assertFails { readSdJwt(changed) }
        assertFails { readSdJwt(text, nonce = NONCE.dropLast(1)) }
        val flipped = text.substringBeforeLast('~') + "~" + flipSignature(text.substringAfterLast('~'))
        assertFails { readSdJwt(flipped) }
        assertEquals(text, flipped.substringBeforeLast('~') + "~" + flipSignature(flipped.substringAfterLast('~')))
    }

    // M-doc-type, M-response-status-9, M-device-alg-fixed and the transcript's mutants.
    @Test
    fun anMdocForThisRequest() {
        val built = wallet.build(mdl)
        val bytes = built.answer("mdl").fromBase64Url()
        assertEquals(mapOf("family_name" to json("Mustermann"), "given_name" to json("Erika")), readMdoc(bytes))
        assertEquals(built.listed("mdl").sortedText(), readMdoc(bytes).values.toList().sortedText())
        fun changed(at: Int) = bytes.copyOf().also { it[at] = (it[at].toInt() xor 1).toByte() }
        val element = bytes.find("Erika".encodeToByteArray())
        assertFails { readMdoc(changed(element)) }
        assertFails { readMdoc(bytes, sessionTranscript(nonce = NONCE.dropLast(1))) }
        // The device's signature stands before the status and its name.
        val signature = bytes.find(text("status") + bytes(0)) - 1
        assertFails { readMdoc(changed(signature)) }
        assertEquals(2, readMdoc(changed(signature).also { it[signature] = bytes[signature] }).size)
    }

    // The request and the transcript of the example in OpenID4VP 1.0 Appendix B.2.6.1: neither
    // side of the comparison is computed here.
    @Test
    fun theStandardsOwnTranscript() {
        val built = wallet.build(agreed(
            wallet.store.read(), mdl, clientId = "x509_san_dns:example.com", nonce = "exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA",
            responseUri = "https://example.com/response", jwk = redirectExampleJwk,
        ))
        val published = "83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac"
        val bytes = built.answer("mdl").fromBase64Url()
        assertEquals(2, readMdoc(bytes, Cbor.decode(HexFormat.of().parseHex(published))).size)
        assertFails { readMdoc(bytes) }
    }

    // M-device-alg-fixed: -7 whatever was agreed.
    @Test
    fun theAgreedAlgorithm() {
        val formats = obj("mso_mdoc" to obj("deviceauth_alg_values" to arr(-9, -7)))
        val bytes = wallet.build(agreed(wallet.store.read(), mdl, formats = formats)).answer("mdl").fromBase64Url()
        assertEquals(2, readMdoc(bytes).size)
        assertTrue(bytes.find(binary(map(head(0, 1) to bytes(0x28)))) > 0)
    }

    @Test
    fun nothingAskedFor() {
        val built = wallet.build(askSdJwt("pid"), askMdoc("mdl"))
        assertEquals(emptyList(), readSdJwt(built.answer("pid")))
        assertEquals(emptyMap(), readMdoc(built.answer("mdl").fromBase64Url()))
    }

    // M-state-dropped, M-state-null, M-queries-swapped.
    @Test
    fun theEnvelope() {
        val built = wallet.build(pid, mdl)
        assertEquals(setOf("vp_token", "state"), built.envelope.keys)
        assertEquals(json(STATE), built.envelope["state"])
        assertEquals(listOf("pid", "mdl"), (built.envelope["vp_token"] as JsonObject).keys.toList())
        assertEquals(2, readSdJwt(built.answer("pid")).size)
        assertEquals(2, readMdoc(built.answer("mdl").fromBase64Url()).size)
        val stateless = wallet.build(agreed(wallet.store.read(), pid, state = null))
        assertEquals(setOf("vp_token"), stateless.envelope.keys)
    }

    // ------------------------------------------------------------------ the issuer's own bytes

    // M-order: the disclosures in the order the query names them.
    @Test
    fun theIssuersOrder() {
        lateinit var credential: String
        val wallet = Wallet().apply { add("dc+sd-jwt", PID_TYPE) { key -> issueSdJwt(PID_TYPE, key, PID_CLAIMS).also { credential = it } } }
        val issued = credential.split('~').drop(1).dropLast(1).filter { disclosed(it).first in names }
        for (order in listOf(names, names.reversedArray())) {
            val text = wallet.build(askSdJwt("pid", *order.map { arr(it) }.toTypedArray())).answer("pid")
            assertEquals(listOf(credential.substringBefore('~')) + issued, text.split('~').dropLast(1))
        }
    }

    // M-disclosure-reencoded: the disclosure is parsed and written again.
    @Test
    fun aDisclosureAsItCame() {
        val raw = """[ "c2FsdA",  "given_name" , "Er\u0069ka" ]""".encodeToByteArray().toBase64Url()
        val wallet = Wallet().apply {
            add("dc+sd-jwt", PID_TYPE) { key ->
                val payload = obj("vct" to PID_TYPE, "cnf" to obj("jwk" to key), "_sd" to arr(sha256(raw.encodeToByteArray()).toBase64Url()))
                val header = obj("alg" to "ES256", "typ" to "dc+sd-jwt", "x5c" to arr(derBase64(Pki.sdJwtCertificate)))
                signJws(header, payload, Pki.sdJwtSigner.keys.private) + "~$raw~"
            }
        }
        val text = wallet.build(askSdJwt("pid", arr("given_name"))).answer("pid")
        assertEquals(raw, text.split('~')[1])
        assertEquals(listOf(json("Erika")), readSdJwt(text))
    }

    private fun encoded(items: Map<DataItem, DataItem>) = items.map { (name, value) -> Cbor.encode(name) to Cbor.encode(value) }.toTypedArray()

    /** An mdoc over [items] and the issuer's signature on it, every length outside the items written as [wide] says. */
    private fun issued(holder: JsonObject, items: List<ByteArray>, wide: Boolean): Pair<ByteArray, ByteArray> {
        val usual = Cbor.decode(issueMdoc(MDL_TYPE, holder, MDL_ELEMENTS).fromBase64Url())["issuerAuth"].asArray
        val security = Cbor.decode(Cbor.decode(usual[2].asBstr).asTagged.asBstr).asMap.filterKeys { it != Tstr("valueDigests") }
        val digests = map(text(MDL_NAMESPACE) to map(*items.mapIndexed { id, item -> head(0, id) to binary(sha256(item)) }.toTypedArray()))
        val payload = embedded(map(*encoded(security), text("valueDigests") to digests))
        val protected = map((if (wide) bytes(0x18, 1) else bytes(1)) to bytes(0x26))
        val signature = es256(Pki.documentSigner.keys.private, array(text("Signature1"), binary(protected), bytes(0x40), binary(payload)))
        val auth = array(binary(protected, wide), map(*encoded(usual[1].asMap)), binary(payload, wide), binary(signature))
        return map(text("nameSpaces") to map(text(MDL_NAMESPACE) to array(*items.toTypedArray())), text("issuerAuth") to auth) to auth
    }

    private val salt = ByteArray(16) { it.toByte() }

    /** The answer to a request for both items, which must hold [items] and the issuer's signature as they were provisioned. */
    private fun carries(items: List<ByteArray>, wide: Boolean): ByteArray {
        lateinit var auth: ByteArray
        val wallet = Wallet().apply {
            add("mso_mdoc", MDL_TYPE) { holder -> issued(holder, items, wide).also { auth = it.second }.first.toBase64Url() }
        }
        val bytes = wallet.build(mdl).answer("mdl").fromBase64Url()
        assertTrue(bytes.find(text(MDL_NAMESPACE) + array(*items.toTypedArray())) > 0, "the items")
        assertTrue(bytes.find(text("issuerAuth") + auth) > 0, "the issuer's signature")
        return bytes
    }

    // M-item-reencoded: an item is opened and written again. Twin: the shortest form of the same.
    @Test
    fun theIssuersItemsAsTheyCame() {
        val odd = listOf(
            openMap(
                text("elementValue") to openArray(text("Erika", wide = true)), text("elementIdentifier") to text("given_name", wide = true),
                text("random") to binary(salt, wide = true), text("digestID") to bytes(0x18, 0),
            ),
            map(
                text("elementValue") to openMap(text("b") to head(0, 1, wide = true), text("a") to bytes(2)),
                text("elementIdentifier") to text("family_name"), text("random") to binary(salt), text("digestID") to bytes(1), wide = true,
            ),
        ).map { embedded(it) }
        val shortest = odd.map { embedded(Cbor.encode(Cbor.decode(Cbor.decode(it).asTagged.asBstr))) }
        assertTrue(odd.zip(shortest).none { (one, other) -> one.contentEquals(other) })
        for (items in listOf(odd, shortest)) {
            assertEquals(mapOf("given_name" to arr("Erika"), "family_name" to obj("b" to 1, "a" to 2)), readMdoc(carries(items, wide = false)))
        }
    }

    // M-frame-reencoded, M-auth-reencoded. The bytes are held to what was provisioned, and each
    // item's digest to the security object.
    @Test
    fun theIssuersFramesAsTheyCame() {
        fun item(id: Int, name: String) = map(
            text("digestID") to bytes(id), text("random") to binary(salt), text("elementIdentifier") to text(name),
            text("elementValue") to text("Erika"),
        )
        carries(listOf(bytes(0xd9, 0, 24) + binary(item(0, "given_name")), embedded(item(1, "family_name"), wide = true)), wide = true)
    }

    // ------------------------------------------------------------------ every value that leaves was listed

    private enum class Form(val depth: Int) { TOP(0), ELEMENTS(1), EVERYTHING(Int.MAX_VALUE) }

    /** The plain values in the disclosures of [text], read here and not by the engine: digests are no values. */
    private fun disclosedValues(text: String): List<JsonElement> = text.split('~').drop(1).dropLast(1).flatMap { raw ->
        values((Json.parseToJsonElement(raw.fromBase64Url().decodeToString()) as JsonArray).last())
    }

    private fun values(value: JsonElement): List<JsonElement> = when (value) {
        is JsonObject -> value.filterKeys { it != "_sd" && it != "..." }.values.flatMap(::values)
        is JsonArray -> value.flatMap(::values)
        else -> listOf(value)
    }

    /**
     * What a path selects by OpenID4VP 1.0 section 7.1.1, null where it is an error or selects
     * nothing. M-index-outer: a number after null counts in the outer array. M-null-releases-all:
     * null releases every element of its array.
     */
    @TestFactory
    fun whatLeavesIsWhatWasListed(): List<DynamicTest> = listOf(
        Triple("""{"given_name":"Ada"}""", """["given_name"]""", """["Ada"]"""),
        Triple("""{"addresses":[{"lines":["x","y"]}]}""", """["addresses",null,"lines",1]""", """["y"]"""),
        Triple("""{"addresses":[{"lines":["x","y"]},{"lines":["z","w"]}]}""", """["addresses",null,"lines",1]""", """["y","w"]"""),
        Triple("""{"a":[[1,2]]}""", """["a",null,1]""", "[2]"),
        Triple("""{"n":["DE","FR"]}""", """["n",null] = ["DE"]""", """["DE"]"""),
        Triple("""{"n":["DE","FR"]}""", """["n",0] = ["DE"]""", """["DE"]"""),
        Triple("""{"n":["DE","FR"]}""", """["n",null,0]""", null),
        Triple("""{"n":[{"t":1},{"t":2}]}""", """["n","t"]""", null),
        Triple("""{"n":["DE","FR"]}""", """["n",1e0]""", null),
        Triple("""{"d":[{"t":1},{"t":2}]}""", """["d",null,"t"]""", "[1,2]"),
        Triple("""{"d":[{"t":1}]}""", """["d",null,"t"]""", "[1]"),
        Triple("""{"d":[{"t":1},{"u":2}]}""", """["d",null,"t"]""", "[1]"),
        Triple("""{"d":[{"x":[1,2]},{"x":[3,4]}]}""", """["d",null,"x",0]""", "[1,3]"),
        Triple("""{"d":[{"t":"a"},{"t":"b"}]}""", """["d",null,"t"] = ["a"]""", """["a"]"""),
        Triple("""{"d":[{"x":{"y":1}},{"x":{"y":2}}]}""", """["d",null,"x","y"]""", "[1,2]"),
        Triple("""{"d":[{"x":[1,2]},{"x":[3]}]}""", """["d",null,"x",null]""", "[1,2,3]"),
        Triple("""{"a":[[1,2],[3]]}""", """["a",null,null]""", "[1,2,3]"),
        Triple("""{"a":[[{"t":1}],[{"t":2}]]}""", """["a",null,null,"t"]""", "[1,2]"),
        Triple("""{"n":["DE","FR"]}""", """["n",null]""", """["DE","FR"]"""),
        Triple("""{"n":["DE"]}""", """["n",null] = ["DE"]""", """["DE"]"""),
        Triple("""{"n":[{"t":1}]}""", """["n",0,"t"]""", "[1]"),
        Triple("""{"n":["DE",{"t":1}]}""", """["n",null,"t"]""", null),
        Triple("""{"a":[[1,2],[3,4]]}""", """["a",null,0]""", "[1,3]"),
        Triple("""{"trips":[["FR","DE"],["IT","ES"]]}""", """["trips",null,1]""", """["DE","ES"]"""),
        Triple(
            """{"jobs":[{"site":["north","red"]},{"site":["south","blue"]},{"site":["east","green"]}]}""",
            """["jobs",null,"site",1]""", """["red","blue","green"]""",
        ),
        Triple("""{"d":[{"t":1},{"u":"other"}]}""", """["d",null,"t"]""", "[1]"),
        Triple("""{"a":[[1,2],["other"]]}""", """["a",null,1]""", "[2]"),
    ).flatMap { (document, path, selected) ->
        Form.entries.map { form ->
            dynamicTest("$path of $document, ${form.name.lowercase()}") { leaves(document, path, selected, form) }
        }
    }

    private fun leaves(document: String, path: String, selected: String?, form: Form) {
        val wallet = Wallet().apply {
            add("dc+sd-jwt", PID_TYPE) { issueSdJwt(PID_TYPE, it, Json.parseToJsonElement(document) as JsonObject, depth = form.depth) }
        }
        val claim = path.split(" = ").map(Json::parseToJsonElement)
            .let { if (it.size == 1) obj("path" to it[0]) else obj("path" to it[0], "values" to it[1]) }
        val query = JsonObject(askSdJwt("pid") + ("claims" to arr(claim)))
        if (selected == null) {
            assertFailsWith<Refused> { agreed(wallet.store.read(), query) }
            return
        }
        val expected = (Json.parseToJsonElement(selected) as JsonArray).toList()
        val built = wallet.build(query)
        val sent = disclosedValues(built.answer("pid"))
        assertEquals(expected, built.asked("pid"), "asked for")
        assertEquals(sent.sortedText(), built.listed("pid").sortedText(), "every value that leaves is listed")
        assertEquals(sent.sortedText(), readSdJwt(built.answer("pid")).sortedText(), "the outside verifier's reading")
        if (form == Form.EVERYTHING) assertEquals(expected.sortedText(), sent.sortedText(), "nothing else leaves")
        // An element in which the path selects nothing stays behind when it has a disclosure of its own.
        if (form == Form.ELEMENTS) assertTrue(json("other") !in sent)
    }
}
