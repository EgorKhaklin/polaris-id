// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.crypto.EcPublicKey
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/**
 * A credential is taken only if the view can show every claim in it. The CBOR is written by hand:
 * no writer would give the forms that are refused.
 */
class HeldTest {
    private val jwk = ecJwk(ecKeys())
    private val name = "family_name"

    // ------------------------------------------------------------------ CBOR by hand

    private fun bytes(vararg values: Int) = ByteArray(values.size) { values[it].toByte() }
    private fun join(parts: List<ByteArray>) = parts.fold(ByteArray(0), ByteArray::plus)
    private val end = bytes(0xff)

    /** The head of an item; [wide] writes its number in two bytes whatever its size. */
    private fun head(major: Int, n: Int, wide: Boolean = false) = when {
        wide || n > 255 -> bytes(major shl 5 or 25, n shr 8, n)
        n > 23 -> bytes(major shl 5 or 24, n)
        else -> bytes(major shl 5 or n)
    }

    private fun text(value: String, wide: Boolean = false) = head(3, value.encodeToByteArray().size, wide) + value.encodeToByteArray()
    private fun binary(value: ByteArray, wide: Boolean = false) = head(2, value.size, wide) + value
    private fun array(vararg items: ByteArray) = head(4, items.size) + join(items.asList())
    private fun map(vararg members: Pair<ByteArray, ByteArray>, wide: Boolean = false) =
        head(5, members.size, wide) + join(members.map { it.first + it.second })
    private fun openMap(vararg members: Pair<ByteArray, ByteArray>) = bytes(0xbf) + join(members.map { it.first + it.second }) + end
    private fun embedded(value: ByteArray, wide: Boolean = false) = bytes(0xd8, 24) + binary(value, wide)

    // ------------------------------------------------------------------ mdocs

    private val issued = Cbor.decode(issueMdoc(MDL_TYPE, jwk, MDL_ELEMENTS).fromBase64Url())["issuerAuth"].asArray
    private val security = Cbor.decode(Cbor.decode(issued[2].asBstr).asTagged.asBstr)

    private fun written(members: DataItem) = members.asMap.map { (key, value) -> Cbor.encode(key) to Cbor.encode(value) }
    private fun inner(member: String) = written(security[member])

    private fun members(value: ByteArray, element: String = name) = arrayOf(
        text("digestID") to head(0, 0), text("random") to binary(ByteArray(16)),
        text("elementIdentifier") to text(element), text("elementValue") to value,
    )

    private fun item(value: ByteArray, element: String = name) = embedded(map(*members(value, element)))
    private fun names(vararg items: ByteArray) = map(text(MDL_NAMESPACE) to array(*items))

    /** The issuer's signature structure, with [protected] and [unprotected] more in its header and [more] in what it signs. */
    private fun auth(
        protected: List<Pair<ByteArray, ByteArray>> = emptyList(), unprotected: List<Pair<ByteArray, ByteArray>> = emptyList(),
        vararg more: Pair<ByteArray, ByteArray>,
    ): ByteArray {
        // A member in [more] stands in for the one the fixture has.
        val replaced = more.map { it.first.asList() }
        val signed = written(security).filter { it.first.asList() !in replaced }
        return array(
            binary(map(head(0, 1) to bytes(0x26), *protected.toTypedArray())),
            map(*written(issued[1]).toTypedArray(), *unprotected.toTypedArray()),
            binary(embedded(map(*signed.toTypedArray(), *more))),
            binary(issued[3].asBstr),
        )
    }

    private fun mdoc(names: ByteArray, auth: ByteArray = auth()) = map(text("nameSpaces") to names, text("issuerAuth") to auth)
    private fun take(credential: ByteArray) = HeldMdoc.parse("credential-1", MDL_TYPE, EcPublicKey.fromJwk(jwk), credential.toBase64Url())
    private fun HeldMdoc.value(element: String = name, namespace: String = MDL_NAMESPACE) =
        select(JsonArray(listOf(json(namespace), json(element))))?.single()?.element

    private fun shows(value: ByteArray, expected: JsonElement) = assertEquals(expected, take(mdoc(names(item(value)))).value())
    private fun refused(credential: ByteArray) =
        assertEquals("provision_format", assertFailsWith<Refused> { take(credential) }.code)
    private fun refusedValue(value: ByteArray) = refused(mdoc(names(item(value))))

    // M-item-more takes an item with a member more, M-item-fewer one with a member fewer. M-item-digest-id and
    // M-item-random take anything under those two names, M-item-digest-sign a number below zero.
    @Test
    fun anItemHasItsFourMembers() {
        val four = members(text("Mustermann"))
        refused(mdoc(names(embedded(map(*four, text("remark") to text("Erika"))))))
        refused(mdoc(names(embedded(map(*four.sliceArray(1..3))))))
        for (value in listOf(text("Erika"), map(text("name") to text("Erika")))) {
            refused(mdoc(names(embedded(map(text("digestID") to value, *four.sliceArray(1..3))))))
            refused(mdoc(names(embedded(map(four[0], text("random") to value, four[2], four[3])))))
        }
        refused(mdoc(names(embedded(map(text("digestID") to head(1, 0), *four.sliceArray(1..3))))))
        assertEquals(json("Mustermann"), take(mdoc(names(embedded(map(*four))))).value())
    }

    // M-repeat-off: a name may stand twice in a map. M-repeat-credential, M-repeat-embedded and M-repeat-protected
    // leave one place out: the credential, the bytes inside a tag 24, the protected header.
    @Test
    fun noNameStandsTwice() {
        val (first, second) = text("Mustermann") to text("Erika")
        val one = item(first)
        refused(mdoc(names(embedded(map(*members(first), text("elementValue") to second)))))
        refused(mdoc(map(text(MDL_NAMESPACE) to array(one), text(MDL_NAMESPACE) to array(item(second, "given_name")))))
        refused(map(text("nameSpaces") to names(one), text("nameSpaces") to names(one), text("issuerAuth") to auth()))
        refused(mdoc(names(one), auth(emptyList(), emptyList(), text("holder") to first, text("holder") to second)))
        refused(mdoc(names(one), auth(protected = listOf(text("holder") to first, text("holder") to second))))
        refused(mdoc(names(one), auth(unprotected = listOf(text("holder") to first, text("holder") to second))))

        val both = take(mdoc(map(text(MDL_NAMESPACE) to array(one), text("other") to array(item(second)))))
        assertEquals(json("Mustermann"), both.value())
        assertEquals(json("Erika"), both.value(namespace = "other"))
    }

    // M-repeat-spelling compares names as written. M-repeat-open, M-repeat-inner, M-repeat-array and M-repeat-tag
    // look past a map of open length, one inside a map, one in an array and one behind a tag.
    @Test
    fun noNameStandsTwiceInAValue() {
        val (a, b) = text("a") to text("b")
        val (one, two) = head(0, 1) to head(0, 2)
        refusedValue(map(a to one, a to two))
        refusedValue(map(a to one, text("a", wide = true) to two))
        refusedValue(openMap(a to one, a to two))
        refusedValue(array(one, map(b to map(a to one, a to two))))
        refusedValue(bytes(0xc6) + map(a to one, a to two))
        shows(map(a to one, b to two), obj("a" to 1, "b" to 2))
        shows(openMap(a to one, b to two), obj("a" to 1, "b" to 2))
        shows(array(one, map(b to map(a to one), a to two)), arr(1, obj("b" to obj("a" to 1), "a" to 2)))
    }

    // M-name-any: a name may be any item, so one in chunks or a number of another width passes for a second name.
    @Test
    fun aNameIsAnIntegerOrTextInOnePiece() {
        val (one, two) = head(0, 1) to head(0, 2)
        val chunks = bytes(0x7f) + text("a") + text("b") + end
        refusedValue(map(text("ab") to one, chunks to two))
        refusedValue(map(chunks to one))
        refusedValue(map(bytes(0xf9, 0x3c, 0) to one, bytes(0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0) to two))
        refusedValue(map(binary(bytes(1)) to one))
        shows(map(text("ab") to one, two to two), obj("ab" to 1, "2" to 2))
        shows(chunks, json("ab"))
    }

    // M-collide-off: two names may become one in JSON. M-value-off asks nothing of a value.
    @Test
    fun noTwoNamesBecomeOne() {
        val (a, b) = text("Mustermann") to text("Erika")
        refusedValue(map(head(0, 1) to a, text("1") to b))
        refusedValue(array(map(head(0, 1) to a, text("1") to b)))
        shows(map(head(0, 1) to a, text("2") to b), obj("1" to "Mustermann", "2" to "Erika"))
    }

    // M-float-off, M-double-off, M-simple-off, M-uint-off, M-nint-off and M-nint-zero each take a value back in,
    // M-nint-edge refuses the last one that has a form. M-value-array, M-value-map, M-value-name and M-value-tag
    // look past one that stands inside another.
    @Test
    fun everyValueHasAForm() {
        val notANumber = bytes(0xf9, 0x7e, 0)
        val nines = bytes(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)
        refusedValue(notANumber)
        refusedValue(bytes(0xfb, 0x7f, 0xf0, 0, 0, 0, 0, 0, 0))
        refusedValue(bytes(0xf7))
        refusedValue(bytes(0xf8, 0xff))
        refusedValue(bytes(0x1b, 0x80, 0, 0, 0, 0, 0, 0, 0))
        refusedValue(bytes(0x3b, 0x80, 0, 0, 0, 0, 0, 0, 0))
        refusedValue(bytes(0x3b, 0xff) + nines)
        refusedValue(array(notANumber))
        refusedValue(map(text("a") to notANumber))
        refusedValue(map(bytes(0x3b, 0xff) + nines to text("a")))
        refusedValue(bytes(0xc6) + notANumber)

        shows(bytes(0xf9, 0x3e, 0), json(1.5f))
        shows(bytes(0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0), json(1.5))
        shows(bytes(0xf4), json(false))
        shows(bytes(0xf5), json(true))
        shows(bytes(0xf6), json(null))
        shows(bytes(0x1b, 0x7f) + nines, json(Long.MAX_VALUE))
        shows(bytes(0x3b, 0x7f) + nines, json(Long.MIN_VALUE))
    }

    // M-utf8-off: text need not be UTF-8. M-utf8-chunk looks past text in chunks.
    @Test
    fun textIsUtf8() {
        val broken = bytes(0x62, 0xc3, 0x28)
        refusedValue(broken)
        refusedValue(map(broken to head(0, 1)))
        refusedValue(bytes(0x7f, 0x61, 0xc3, 0x61, 0xa9) + end)
        shows(bytes(0x62, 0xc3, 0xa9), json("\u00e9"))
        shows(bytes(0x7f, 0x62, 0xc3, 0xa9, 0x61, 0x61) + end, json("\u00e9a"))
        shows(binary(bytes(0xc3, 0x28)), json("wyg"))
    }

    // How a length is written is the issuer's choice (RFC 8949 section 4.1 only prefers the shortest).
    // M-shortest-only takes no other form.
    @Test
    fun lengthsMayBeWrittenLong() {
        val privilege = map(text("vehicle_category_code") to text("B"), wide = true)
        shows(array(privilege), arr(obj("vehicle_category_code" to "B")))
        val item = embedded(map(*members(text("Mustermann", wide = true)), wide = true), wide = true)
        assertEquals(json("Mustermann"), take(mdoc(names(item))).value())
        assertEquals(json("Mustermann"), take(mdoc(names(embedded(openMap(*members(text("Mustermann"))))))).value())
    }

    // M-list-value-off: what the view lists beside the elements may have a value it cannot show.
    // M-mso-inner-unlisted leaves out what stands inside a member the standard names, M-mso-key-info its keyInfo.
    @Test
    fun theSecurityObjectIsShown() {
        val names = names(item(text("Mustermann")))
        fun signed(vararg more: Pair<ByteArray, ByteArray>) = mdoc(names, auth(emptyList(), emptyList(), *more))
        fun with(member: String, key: String, value: ByteArray) =
            signed(text(member) to map(*inner(member).toTypedArray(), text(key) to value))
        refused(signed(text("holder") to bytes(0xf7)))
        refused(with("deviceKeyInfo", "keyInfo", map(bytes(0x20) to bytes(0xf7))))
        refused(with("validityInfo", "holder", bytes(0xf7)))

        fun always(credential: ByteArray) = take(credential).beside(emptyList()).always
        // Every member the standard names is listed by name. M-mso-name-* and M-mso-inner-name-* each forget one.
        val update = with("validityInfo", "expectedUpdate", bytes(0xc0) + text("2027-01-02T00:00:00Z"))
        val authorized = with("deviceKeyInfo", "keyAuthorizations", map(text("nameSpaces") to array(text("a"))))
        for (credential in listOf(signed(), update, authorized)) assertEquals(emptyList(), always(credential))
        val status = take(signed(text("status") to map(text("status_list") to map()))).beside(emptyList())
        val known = setOf("version", "digestAlgorithm", "valueDigests", "deviceKeyInfo", "docType", "validityInfo", "status")
        assertEquals(emptyList(), status.always)
        assertEquals(known + setOf("alg", "x5chain"), status.technical.toSet())
        assertEquals(listOf(Located(listOf("holder"), json("Erika"))), always(signed(text("holder") to text("Erika"))))
        assertEquals(
            listOf(Located(listOf("deviceKeyInfo", "keyInfo"), obj("-1" to "Erika"))),
            always(with("deviceKeyInfo", "keyInfo", map(bytes(0x20) to text("Erika")))),
        )
        assertEquals(
            listOf(Located(listOf("validityInfo", "holder"), json("Erika"))), always(with("validityInfo", "holder", text("Erika"))),
        )
    }

    // ------------------------------------------------------------------ the header of the issuer's signature

    // M-mdoc-header-protected and M-mdoc-header-unprotected leave one part out, M-mdoc-header-unlisted the values
    // of both and M-mdoc-header-names the names.
    @Test
    fun anMdocsHeaderIsShown() {
        val names = names(item(text("Mustermann")))
        val held = take(mdoc(names, auth(
            protected = listOf(head(0, 4) to binary(bytes(1)), text("holder") to text("Erika")),
            unprotected = listOf(head(0, 34) to array(bytes(0x2f), binary(bytes(1))), head(0, 300) to text("Berlin")),
        )))
        val listed = listOf(Located(listOf("holder"), json("Erika")), Located(listOf("300"), json("Berlin")))
        assertEquals(listed, held.beside(emptyList()).always)
        val plain = take(mdoc(names)).beside(emptyList())
        assertEquals(emptyList(), plain.always)
        assertEquals(setOf("alg", "x5chain"), plain.technical.toSet() - security.asMap.keys.map { it.asTstr }.toSet())
        assertEquals(setOf("kid", "x5t"), held.beside(emptyList()).technical.toSet() - plain.technical.toSet())
        // Every label the clauses name, and a text that spells one of them. M-mdoc-name-* each forget one.
        val labels = listOf(2, 3, 4, 5, 6, 16, 32, 34, 35).map { head(0, it) to binary(bytes(1)) }
        val every = take(mdoc(names, auth(unprotected = labels + (text("alg") to text("Erika"))))).beside(emptyList())
        val spelled = setOf("crit", "content type", "kid", "IV", "Partial IV", "typ", "x5bag", "x5t", "x5u")
        assertEquals(plain.technical.toSet() + spelled, every.technical.toSet())
        assertEquals(listOf(Located(listOf("alg"), json("Erika"))), every.always)
        refused(mdoc(names, auth(unprotected = listOf(text("holder") to bytes(0xf7)))))
        refused(mdoc(names, auth(protected = listOf(text("holder") to bytes(0xf7)))))
        // M-mdoc-header-label: this label is no known one, but wraps around to 4 in 64 bits. M-mdoc-header-text takes
        // the text "alg" for label 1.
        refused(mdoc(names, auth(unprotected = listOf(bytes(0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfb) to text("Erika")))))
    }

    private fun sdJwt(vararg header: Pair<String, Any?>): HeldSdJwt {
        val issued = issueSdJwt(PID_TYPE, jwk, IDENTITY_CLAIMS)
        val (jwt, disclosures) = issued.substringBefore('~') to issued.substringAfter('~')
        val (first, payload) = jwt.split('.')
        val more = JsonObject((HeldSdJwt.json(first) as JsonObject) + obj(*header))
        val signed = signJws(more, HeldSdJwt.json(payload) as JsonObject, Pki.sdJwtSigner.keys.private)
        return HeldSdJwt.parse("credential-1", PID_TYPE, EcPublicKey.fromJwk(jwk), "$signed~$disclosures")
    }

    // The header may have members of any name (RFC 7515 section 4.3).
    // M-jwt-header-unlisted leaves them out, M-jwt-header-names drops the names, M-jwt-header-whole lists an object
    // as one value, M-jwt-names-shared takes a claim for one of the header's members because it has the same name.
    @Test
    fun anSdJwtsHeaderIsShown() {
        val plain = sdJwt().beside(emptyList())
        assertEquals(emptyList(), plain.always)
        assertEquals(listOf("vct", "iss", "iat", "exp", "cnf", "alg", "typ", "x5c"), plain.technical)
        // M-jwt-name-* each forget one.
        val names = listOf("jku", "jwk", "kid", "x5u", "x5t", "x5t#S256", "cty", "crit")
        assertEquals(plain.copy(technical = plain.technical + names), sdJwt(*names.map { it to "1" }.toTypedArray()).beside(emptyList()))
        val more = sdJwt("sub" to "Erika", "iss" to "https://issuer.test.example", "address" to obj("country" to "DE")).beside(emptyList())
        assertEquals(listOf(Located(listOf("sub"), json("Erika")), Located(listOf("address", "country"), json("DE"))), more.always)
        assertEquals(plain.technical, more.technical)
        assertEquals(emptyList(), more.bundled)
        val claim = HeldSdJwt.parse("credential-1", PID_TYPE, EcPublicKey.fromJwk(jwk), issueSdJwt(PID_TYPE, jwk, obj(), obj("kid" to "7")))
        assertEquals(listOf(Located(listOf("kid"), json("7"))), claim.beside(emptyList()).always)
    }
}
