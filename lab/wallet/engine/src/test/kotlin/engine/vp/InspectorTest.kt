// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.DynamicTest.dynamicTest
import org.junit.jupiter.api.TestFactory
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.DataItem
import org.multipaz.cbor.Tagged
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborArray
import org.multipaz.cbor.buildCborMap
import org.multipaz.cbor.toDataItem
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.assertEquals

/**
 * The last look before the answer is encrypted. Every row is a good answer, built by hand, with one
 * thing changed; "good" and the rows that expect null are the twins. Each mutant takes out the
 * comparison a row names.
 */
class InspectorTest {
    private val holder = ecKeys()
    private val other = ecKeys()

    private fun verdict(consented: Consented, envelope: String): String? = try {
        runBlocking { Inspector(consented) { T0 }.check(envelope) }
        null
    } catch (e: Refused) {
        e.code
    }

    private fun row(name: String, expected: String?, consented: Consented, envelope: () -> String): DynamicTest =
        dynamicTest(name) { assertEquals(expected, verdict(consented, envelope())) }

    /** The answer tells something more of the issuer's at [place]: good where the view gave it, refused where it did not. */
    private fun shownOrNot(name: String, consented: Consented, vararg place: Any, envelope: () -> String): List<DynamicTest> {
        val share = consented.shares.single()
        val rest = share.told.filter { it.location != place.toList() }
        assertEquals(share.told.size - 1, rest.size, "the view gives $name once")
        return listOf(
            row("$name, shown", null, consented, envelope),
            row("$name, not shown", "inspector_claims", consented.with(listOf(share.with(told = rest))), envelope),
        )
    }

    private fun under(group: String, rows: List<DynamicTest>) = rows.map { dynamicTest("$group: ${it.displayName}", it.executable) }

    // ------------------------------------------------------------------ the envelope and its queries

    private val identity = issueSdJwt(PID_TYPE, ecJwk(holder), IDENTITY_CLAIMS)
    private val both = arrayOf("given_name", "family_name")
    private val paths = both.map { arr(it) }.toTypedArray()
    private val identityHeld = listOf(sdJwtHeld("credential-1", identity, holder))
    private val pid = agreed(identityHeld, askSdJwt("pid", *paths))
    private fun answer(change: SdJwtAnswer.() -> Unit = {}) = SdJwtAnswer(identity, holder, *both).apply(change).text()

    @TestFactory
    fun theEnvelope(): List<DynamicTest> {
        val good = answer()
        val stateless = agreed(identityHeld, askSdJwt("pid", *paths), state = null)
        fun one(name: String, expected: String?, envelope: String, consented: Consented = pid) = row(name, expected, consented) { envelope }
        return under("envelope", listOf(
            one("good", null, envelope("pid" to arr(good))),
            one("no state, none asked", null, envelope("pid" to arr(good), state = null), stateless),
            // M-i1-members, M-i1-state.
            one("state dropped", "inspector_envelope", envelope("pid" to arr(good), state = null)),
            one("state of another request", "inspector_envelope", envelope("pid" to arr(good), state = "other")),
            one("state nobody sent", "inspector_envelope", envelope("pid" to arr(good)), stateless),
            one("a member more", "inspector_envelope", obj("vp_token" to obj("pid" to arr(good)), "state" to STATE, "iss" to "x").toString()),
            one("not an object", "inspector_envelope", "[]"),
            // M-i2-ids, M-i2-one.
            one("another id", "inspector_queries", envelope("other" to arr(good))),
            one("an id more", "inspector_queries", envelope("pid" to arr(good), "other" to arr(good))),
            one("no id", "inspector_queries", envelope()),
            one("two answers to one query", "inspector_queries", envelope("pid" to arr(good, good))),
            one("no answer to a query", "inspector_queries", envelope("pid" to arr())),
            one("an answer that is no list", "inspector_queries", envelope("pid" to good)),
            one("an answer that is no text", "inspector_queries", envelope("pid" to arr(obj("a" to good)))),
        ))
    }

    // ------------------------------------------------------------------ what leaves, SD-JWT VC

    private val jobs = obj("jobs" to arr(
        obj("year" to 2020, "site" to "north", "role" to "chief"), obj("year" to 2021, "site" to "south", "role" to "chief"),
    ))

    /** The two names, each in a disclosure that its issuer wrote with padding. */
    private fun withPadding(): String {
        val disclosures = listOf("given_name" to "Erika", "family_name" to "Mustermann").map { (name, value) ->
            listOf("salt", "salts", "saltss").map { arr(it, name, value).toString().encodeToByteArray() }
                .map(Base64.getUrlEncoder()::encodeToString).first { it.endsWith("=") }
        }
        val (header, payload) = issueSdJwt(PID_TYPE, ecJwk(holder), obj()).substringBefore('~').split('.').take(2)
            .map { HeldSdJwt.json(it) as JsonObject }
        val signed = JsonObject(payload + obj("_sd" to disclosures.map { sha256(it.encodeToByteArray()).toBase64Url() }))
        return (listOf(signJws(header, signed, Pki.sdJwtSigner.keys.private)) + disclosures).joinToString("~", postfix = "~")
    }

    @TestFactory
    fun whatAnSdJwtTells(): List<DynamicTest> {
        fun one(name: String, expected: String?, consented: Consented = pid, change: SdJwtAnswer.() -> Unit) =
            row(name, expected, consented) { envelope("pid" to arr(answer(change))) }
        val pieces = { answer: SdJwtAnswer -> answer.disclosures.map { Piece(null, it.encodeToByteArray()) } }

        // The record's list may be wrong too. Then only the values stand between it and the verifier.
        fun forged(name: String, credential: String, asked: Array<JsonArray>, expected: String?, output: SdJwtAnswer): DynamicTest {
            val consented = agreed(listOf(sdJwtHeld("credential-1", credential, holder)), askSdJwt("pid", *asked))
            val share = consented.shares.single()
            return row(name, expected, consented.with(listOf(share.with(pieces = pieces(output))))) { envelope("pid" to arr(output.text())) }
        }

        val second = issueSdJwt(PID_TYPE, ecJwk(other), IDENTITY_CLAIMS)
        val copies = agreed(identityHeld + sdJwtHeld("credential-2", second, other), askSdJwt("pid"))
        val work = issueSdJwt(PID_TYPE, ecJwk(holder), jobs)
        val siteAndRole = arrayOf(arr("jobs", 0, "site"), arr("jobs", 1, "role"))
        val working = agreed(listOf(sdJwtHeld("credential-1", work, holder)), askSdJwt("pid", *siteAndRole))
        // The issuer writes job 0 (year, site, role, the job), job 1 the same way, then the list.
        val right = SdJwtAnswer(work, holder) { index, _ -> index in setOf(1, 3, 6, 7, 8) }
        val wrongRole = SdJwtAnswer(work, holder) { index, _ -> index in setOf(1, 2, 3, 8) }
        val stray = issueSdJwt(PID_TYPE, ecJwk(holder), obj("nickname" to "Rika")).split('~')[1]
        val named = withHeader(identity, "sub" to "Erika")
        val withName = agreed(listOf(sdJwtHeld("credential-1", named, holder)), askSdJwt("pid", *paths))
        val nameShare = withName.shares.single()
        fun namedAnswer() = envelope("pid" to arr(SdJwtAnswer(named, holder, *both).text()))

        val named2 = withHeader(issueSdJwt(PID_TYPE, ecJwk(holder), JsonObject(IDENTITY_CLAIMS + obj("sub" to "Erika"))), "sub" to "Erika")
        val twice = agreed(listOf(sdJwtHeld("credential-1", named2, holder)), askSdJwt("pid", arr("sub")))
        fun twiceAnswer() = envelope("pid" to arr(SdJwtAnswer(named2, holder, "sub").text()))

        fun whole(credential: String, vararg asked: JsonArray) =
            agreed(listOf(sdJwtHeld("credential-1", credential, holder)), askSdJwt("pid", *asked)) to
                { envelope("pid" to arr(SdJwtAnswer(credential, holder) { _, _ -> true }.text())) }
        val (empty, emptyAnswer) = whole(
            issueSdJwt(PID_TYPE, ecJwk(holder), obj("nationalities" to arr(), "address" to obj())), arr("nationalities"), arr("address"),
        )
        val (deep, deepAnswer) = whole(issueSdJwt(PID_TYPE, ecJwk(holder), obj("person" to obj("iss" to "Erika"))), arr("person"))
        val (nested, nestedAnswer) = whole(withHeader(identity, "sub" to obj("name" to "Erika")), *paths)
        val (padded, paddedAnswer) = whole(withPadding(), *paths)

        return under("sd-jwt", listOf(
            // M-list-off.
            one("a disclosure less", "inspector_list") { disclosures = disclosures.take(1) },
            one("a disclosure more", "inspector_list", agreed(identityHeld, askSdJwt("pid", paths[0]))) {},
            one("disclosures in another order", "inspector_list") { disclosures = disclosures.reversed() },
            one("one disclosure twice", "inspector_list") { disclosures = disclosures + disclosures.first() },
            one("a disclosure written another way", "inspector_list") { disclosures = disclosures.map { "$it=" } },
            // M-list-without-issuer. The values are the same and the signature is good, for the other copy's key.
            row("the other copy", "inspector_list", copies) { envelope("pid" to arr(SdJwtAnswer(second, other).text())) },
            row("the copy that was shown", null, copies) { envelope("pid" to arr(SdJwtAnswer(identity, holder).text())) },
            row("the role of the other job", "inspector_list", working) { envelope("pid" to arr(wrongRole.text())) },
            row("the role of the right job", null, working) { envelope("pid" to arr(right.text())) },
            // M-inspect-values-off, M-place-as-element: the list agrees with the output, the view does not.
            forged("list wrong: the role of the other job", work, siteAndRole, "inspector_claims", wrongRole),
            forged("list right: the role of the right job", work, siteAndRole, null, right),
            forged("list wrong: a value nobody was shown", identity, arrayOf(paths[0]), "inspector_claims", SdJwtAnswer(identity, holder, *both)),
            forged("list wrong: a value is missing", identity, paths, "inspector_claims", SdJwtAnswer(identity, holder, both[0])),
            // M-stray: a disclosure whose digest stands nowhere tells a reader who looks at it something.
            forged("list wrong: a disclosure without a digest", identity, paths, "inspector_sd_jwt",
                SdJwtAnswer(identity, holder, *both).apply { disclosures = disclosures + stray }),
            // M-header-unread, M-technical-trusted: what the header tells, and the view's own list of names.
            row("a name in the header, shown", null, withName) { namedAnswer() },
            row("a name in the header, not shown", "inspector_claims", withName.with(listOf(
                nameShare.with(told = nameShare.told.filter { it.location != listOf("sub") }),
            ))) { namedAnswer() },
            row("a name in the header, listed as technical", "inspector_claims", withName.with(listOf(
                nameShare.with(told = nameShare.told.filter { it.location != listOf("sub") }, technical = nameShare.technical + "sub"),
            ))) { namedAnswer() },
            // M-values-as-set: the header and a disclosure say the same thing at the same place.
            row("a name told twice, shown twice", null, twice) { twiceAnswer() },
            row("a name told twice, shown once", "inspector_claims", twice.with(listOf(
                twice.shares.single().let { it.with(told = it.told.distinct()) },
            ))) { twiceAnswer() },
            // M-element-off.
            row("a value other than was shown", "inspector_claims", pid.with(listOf(pid.shares.single().let { share ->
                share.with(told = share.told.map { if (it.location == listOf("given_name")) Located(it.location, json("Rika")) else it })
            }))) { envelope("pid" to arr(answer())) },
            // M-technical-unchecked.
            row("a technical name the view left out", "inspector_claims", pid.with(listOf(
                pid.shares.single().let { it.with(technical = it.technical - "cnf") },
            ))) { envelope("pid" to arr(answer())) },
            row("a technical name that is not there", "inspector_claims", pid.with(listOf(
                pid.shares.single().let { it.with(technical = it.technical + "nbf") },
            ))) { envelope("pid" to arr(answer())) },
            // M-issued-padding: the issuer's own spelling is no fault.
            row("disclosures written with padding", null, padded, paddedAnswer),
        ) +
            // M-empty-list-silent, M-empty-object-silent.
            shownOrNot("an empty list", empty, "nationalities", envelope = emptyAnswer) +
            shownOrNot("an empty object", empty, "address", envelope = emptyAnswer) +
            // M-inner-technical: a credential's own names are its own at the top alone.
            shownOrNot("a member called iss inside a claim", deep, "person", "iss", envelope = deepAnswer) +
            // M-header-flat.
            shownOrNot("a member inside a header's member", nested, "sub", "name", envelope = nestedAnswer))
    }

    // M-queries-pooled: what the answers tell is compared all together.
    @TestFactory
    fun eachQueryHasItsOwnAnswer(): List<DynamicTest> {
        val second = issueSdJwt(IDENTITY_TYPE, ecJwk(other), IDENTITY_CLAIMS)
        val held = identityHeld + sdJwtHeld("credential-2", second, other, IDENTITY_TYPE)
        val consented = agreed(held, askSdJwt("one", *paths), askSdJwt("two", *paths, type = IDENTITY_TYPE))
        val answers = listOf(SdJwtAnswer(identity, holder, *both).text(), SdJwtAnswer(second, other, *both).text())
        return under("two queries", listOf(
            row("each under its id", null, consented) { envelope("one" to arr(answers[0]), "two" to arr(answers[1])) },
            row("swapped", "inspector_list", consented) { envelope("one" to arr(answers[1]), "two" to arr(answers[0])) },
        ))
    }

    // ------------------------------------------------------------------ the holder's signature, SD-JWT VC

    @TestFactory
    fun theKeyBinding(): List<DynamicTest> {
        fun one(name: String, expected: String? = "inspector_sd_jwt", change: SdJwtAnswer.() -> Unit) =
            row(name, expected, pid) { envelope("pid" to arr(answer(change))) }
        fun claim(name: String, member: String, value: Any?, expected: String? = "inspector_sd_jwt") =
            one(name, expected) { claims = claims.with(member, value) }
        fun SdJwtAnswer.presentedHash() =
            sha256((listOf(jwt) + disclosures).joinToString("~", postfix = "~").encodeToByteArray()).toBase64Url()
        val numeric = agreed(identityHeld, askSdJwt("pid", *paths), nonce = "12345")
        return under("key binding", listOf(
            // M-string-off.
            row("a nonce of digits", null, numeric) { envelope("pid" to arr(answer { claims = claims.with("nonce", "12345") })) },
            row("the same digits as a number", "inspector_sd_jwt", numeric) { envelope("pid" to arr(answer { claims = claims.with("nonce", 12345) })) },
            // M-kb-header.
            one("typ JWT") { header = header.with("typ", "JWT") },
            one("no typ") { header = header.without("typ") },
            one("alg of another name") { header = header.with("alg", "ESP256") },
            one("a header member more") { header = header.with("kid", "1") },
            // M-kb-members, M-kb-aud, M-kb-nonce, M-kb-hash.
            claim("a claim more", "sub", "Erika"),
            claim("aud without its prefix", "aud", CLIENT_ID.substringAfter(':')),
            claim("aud in a list", "aud", arr(CLIENT_ID)),
            claim("another nonce", "nonce", "other"),
            one("no nonce") { claims = claims.without("nonce") },
            one("sd_hash over the issuer JWT alone") { hashed = { it.substringBefore('~') } },
            one("sd_hash without the last tilde") { hashed = { it.dropLast(1) } },
            one("sd_hash written out", null) { claims = claims.with("sd_hash", presentedHash()) },
            one("sd_hash with padding") { claims = claims.with("sd_hash", presentedHash() + "=") },
            // M-unpad-lenient.
            row("a signature with padding", "inspector_sd_jwt", pid) { envelope("pid" to arr(answer() + "==")) },
            // M-kb-iat.
            claim("60 seconds old", "iat", T0.epochSecond - 60, null),
            claim("61 seconds old", "iat", T0.epochSecond - 61),
            claim("60 seconds ahead", "iat", T0.epochSecond + 60, null),
            claim("61 seconds ahead", "iat", T0.epochSecond + 61),
            claim("a time in a string", "iat", T0.epochSecond.toString()),
            claim("a time that is no whole second", "iat", T0.epochSecond + 0.5),
            // M-kb-signature.
            one("signed with another key") { keys = other },
            row("a signature with one bit changed", "inspector_sd_jwt", pid) {
                val text = answer()
                envelope("pid" to arr(text.substringBeforeLast('~') + "~" + flipSignature(text.substringAfterLast('~'))))
            },
            row("no key binding", "inspector_sd_jwt", pid) { envelope("pid" to arr(answer().substringBeforeLast('~') + "~")) },
        ))
    }

    // ------------------------------------------------------------------ an mdoc

    private val license = issueMdoc(MDL_TYPE, ecJwk(holder), MDL_ELEMENTS)
    private val licenseHeld = listOf(mdocHeld("credential-1", license, holder))
    private val mdl = agreed(licenseHeld, askMdoc("mdl", *both))
    private fun response(change: MdocAnswer.() -> Unit = {}) = MdocAnswer(license, holder, *both).apply(change).text()

    private fun mdocRow(name: String, expected: String?, consented: Consented = mdl, change: MdocAnswer.() -> Unit = {}) =
        row(name, expected, consented) { envelope("mdl" to arr(response(change))) }

    private fun pieces(answer: MdocAnswer) = answer.items.map { Piece(MDL_NAMESPACE, Cbor.encode(it)) }

    /** The license with its unprotected header or its security object changed. */
    private fun licensed(header: (DataItem) -> DataItem = { it }, security: (DataItem) -> DataItem = { it }): String {
        val issued = Cbor.decode(license.fromBase64Url())
        val auth = issued["issuerAuth"].asArray
        val payload = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(security(Cbor.decode(Cbor.decode(auth[2].asBstr).asTagged.asBstr)))))
        return Cbor.encode(issued.with("issuerAuth", buildCborArray {
            add(auth[0])
            add(header(auth[1]))
            add(Bstr(Cbor.encode(payload)))
            add(auth[3])
        })).toBase64Url()
    }

    private val bySha512 = licensed { security ->
        val items = Cbor.decode(license.fromBase64Url())["nameSpaces"][MDL_NAMESPACE].asArray
        security.with("digestAlgorithm", Tstr("SHA-512")).with("valueDigests", buildCborMap {
            put(MDL_NAMESPACE, buildCborMap {
                items.forEachIndexed { id, item -> put(id.toLong(), Bstr(MessageDigest.getInstance("SHA-512").digest(Cbor.encode(item)))) }
            })
        })
    }

    @TestFactory
    fun whatAnMdocTells(): List<DynamicTest> {
        val second = issueMdoc(MDL_TYPE, ecJwk(other), MDL_ELEMENTS)
        val copies = agreed(licenseHeld + mdocHeld("credential-2", second, other), askMdoc("mdl"))
        fun forged(name: String, expected: String?, vararg asked: String, output: MdocAnswer): DynamicTest {
            val consented = agreed(licenseHeld, askMdoc("mdl", *asked))
            val share = consented.shares.single().with(pieces = pieces(output))
            return row(name, expected, consented.with(listOf(share))) { envelope("mdl" to arr(output.text())) }
        }
        fun changedItem() = MdocAnswer(license, holder, *both).apply {
            items = items.mapIndexed { index, item ->
                val element = Cbor.decode(item.asTagged.asBstr)
                if (index > 0) item else Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(element.with("random", Bstr(ByteArray(16))))))
            }
        }
        val marked = issueMdoc(MDL_TYPE, ecJwk(holder), MDL_ELEMENTS, mapOf("holder" to Tstr("Erika")))
        val withMark = agreed(listOf(mdocHeld("credential-1", marked, holder)), askMdoc("mdl", *both))
        val share = withMark.shares.single()
        fun markedAnswer() = envelope("mdl" to arr(MdocAnswer(marked, holder, *both).text()))
        val hidden = share.told.filter { it.location != listOf("holder") }
        fun whole(credential: String) = agreed(listOf(mdocHeld("credential-1", credential, holder)), askMdoc("mdl", *both)) to
            { envelope("mdl" to arr(MdocAnswer(credential, holder, *both).text())) }
        val (labeled, labeledAnswer) = whole(licensed(header = { it.with("alg", Tstr("Erika")) }))
        val (noted, notedAnswer) = whole(licensed { it.with("validityInfo", it["validityInfo"].with("note", Tstr("Erika"))) })
        val keyInfo = buildCborMap { put(1L, "Erika") }
        val (keyed, keyedAnswer) = whole(licensed { it.with("deviceKeyInfo", it["deviceKeyInfo"].with("keyInfo", keyInfo)) })
        val (sha512, sha512Answer) = whole(bySha512)
        // The record and the output agree on a namespace the issuer signed no digest for.
        val elsewhere = mdl.shares.single().let { given ->
            val (items, others) = given.told.partition { it.location.first() == MDL_NAMESPACE }
            mdl.with(listOf(given.with(
                pieces = given.pieces.map { Piece("Erika", it.bytes) },
                told = items.map { Located(listOf("Erika") + it.location.drop(1), it.element) } + others,
            )))
        }
        return under("mdoc", listOf(
            mdocRow("good", null),
            mdocRow("nothing asked for", null, agreed(licenseHeld, askMdoc("mdl"))) { items = emptyList() },
            // M-list-off, M-list-without-issuer.
            mdocRow("an item less", "inspector_list") { items = items.take(1) },
            mdocRow("an item more", "inspector_list") { items = items + held.last() },
            mdocRow("items in another order", "inspector_list") { items = items.reversed() },
            mdocRow("one item twice", "inspector_list") { items = items + items.first() },
            row("the other copy", "inspector_list", copies) { envelope("mdl" to arr(MdocAnswer(second, other).text())) },
            row("the copy that was shown", null, copies) { envelope("mdl" to arr(MdocAnswer(license, holder).text())) },
            // M-list-namespace.
            mdocRow("the items under another namespace", "inspector_list") {
                issuerSigned = { it.with("nameSpaces", buildCborMap { put("Erika", it["nameSpaces"][MDL_NAMESPACE]) }) }
            },
            // M-inspect-values-off.
            forged("list wrong: a value nobody was shown", "inspector_claims", both[0], output = MdocAnswer(license, holder, *both)),
            forged("list wrong: a value is missing", "inspector_claims", *both, output = MdocAnswer(license, holder, both[0])),
            // M-item-digest.
            forged("list wrong: an item the issuer did not sign", "inspector_mdoc", *both, output = changedItem()),
            // M-mso-unread, M-technical-trusted.
            row("a name in the security object, shown", null, withMark) { markedAnswer() },
            row("a name in the security object, not shown", "inspector_claims", withMark.with(listOf(share.with(told = hidden)))) { markedAnswer() },
            row("a name in the security object, listed as technical", "inspector_claims",
                withMark.with(listOf(share.with(told = hidden, technical = share.technical + "holder")))) { markedAnswer() },
            // M-digest-any-namespace.
            mdocRow("list wrong: the items under another namespace", "inspector_mdoc", elsewhere) {
                issuerSigned = { it.with("nameSpaces", buildCborMap { put("Erika", it["nameSpaces"][MDL_NAMESPACE]) }) }
            },
            // M-digest-sha256-only.
            row("digests by SHA-512", null, sha512, sha512Answer),
        ) +
            // M-label-by-name: a label written as text is not the numbered label of that name.
            shownOrNot("a text label called alg", labeled, "alg", envelope = labeledAnswer) +
            // M-inside-unread, M-key-info-known.
            shownOrNot("a name inside validityInfo", noted, "validityInfo", "note", envelope = notedAnswer) +
            shownOrNot("keyInfo", keyed, "deviceKeyInfo", "keyInfo", envelope = keyedAnswer))
    }

    @TestFactory
    fun theDeviceResponse(): List<DynamicTest> {
        fun one(name: String, change: MdocAnswer.() -> Unit) = mdocRow(name, "inspector_mdoc", mdl, change)
        val empty = Tagged(Tagged.ENCODED_CBOR, Bstr(byteArrayOf(0xa0.toByte())))
        fun MdocAnswer.auth(change: (DataItem) -> DataItem) {
            deviceSigned = { it.with("deviceAuth", change(it["deviceAuth"])) }
        }
        val forEsp256 = agreed(licenseHeld, askMdoc("mdl", *both), formats = obj("mso_mdoc" to obj("deviceauth_alg_values" to arr(-9))))
        val esp256: MdocAnswer.() -> Unit = { protected = Cbor.encode(buildCborMap { put(1L, -9) }) }
        return under("response", listOf(
            // M-response-shape.
            one("another version") { response = { it.with("version", Tstr("1.1")) } },
            one("a status that is an error") { response = { it.with("status", 10.toDataItem()) } },
            one("an error beside the document") { response = { it.with("documentErrors", buildCborArray { }) } },
            one("two documents") { response = { r -> r.with("documents", buildCborArray { repeat(2) { add(r["documents"].asArray[0]) } }) } },
            one("no document") { response = { it.with("documents", buildCborArray { }) } },
            one("a member more in the document") { document = { it.with("errors", buildCborMap { }) } },
            one("another document type") { docType = "org.example.other" },
            one("a document type the device did not sign") { document = { it.with("docType", Tstr("org.example.other")) } },
            one("a member more beside the issuer's") { issuerSigned = { it.with("more", Tstr("Erika")) } },
            // M-empty-namespace: a name with nothing under it still says its name.
            one("a namespace with no item") { issuerSigned = { it.with("nameSpaces", it["nameSpaces"].with("Erika", buildCborArray { })) } },
            one("no namespace where the member stands") { items = emptyList(); issuerSigned = { it.with("nameSpaces", buildCborMap { }) } },
            // M-device-names: what the device itself says is nothing.
            one("the device names an element") {
                deviceNamespaces = Tagged(Tagged.ENCODED_CBOR, Bstr(Cbor.encode(buildCborMap { put("a", buildCborMap { put("b", "Erika") }) })))
            },
            one("device names without their tag") { deviceSigned = { it.with("nameSpaces", empty.taggedItem) } },
            one("a MAC beside the signature") { auth { it.with("deviceMac", buildCborArray { }) } },
            // M-device-header, M-device-payload.
            mdocRow("the algorithm that was agreed, -9", null, forEsp256, esp256),
            mdocRow("-9 where -7 was agreed", "inspector_mdoc", mdl, esp256),
            mdocRow("-7 where -9 was agreed", "inspector_mdoc", forEsp256),
            one("a protected header with a member more") { protected = Cbor.encode(buildCborMap { put(1L, -7); put(4L, "1") }) },
            one("an unprotected header") { unprotected = buildCborMap { put(4L, "1") } },
            one("the payload attached") { payload = Bstr(deviceAuthentication()) },
            // M-device-signature, M-transcript-*: signed with another key or over another request.
            one("signed with another key") { keys = other },
            one("a signature with one bit changed") { signature = { es256(keys.private, it).also { s -> s[63] = (s[63].toInt() xor 1).toByte() } } },
            // M-signature-size.
            one("a signature written longer") {
                signature = { val s = es256(keys.private, it); ByteArray(16) + s.copyOf(32) + ByteArray(16) + s.copyOfRange(32, 64) }
            },
            one("a transcript of another client") { clientId = CLIENT_ID.substringAfter(':') },
            one("a transcript of another nonce") { nonce = "other" },
            one("a transcript of another address") { responseUri = "https://$VERIFIER_HOST/request" },
            one("a transcript of another key") { thumbprint = Bstr(Thumbprint.ecP256(ecJwk(other))) },
            row("not base64url", "inspector_mdoc", mdl) { envelope("mdl" to arr("*")) },
        ))
    }

    // ------------------------------------------------------------------ the seal

    @TestFactory
    fun theSeal(): List<DynamicTest> {
        val epk = ecJwk(other)
        val good = obj("alg" to "ECDH-ES", "enc" to "A256GCM", "kid" to "key-1", "epk" to epk)
        fun one(name: String, expected: String?, header: JsonElement = good, tail: String = "..aXY.dGV4dA.dGFn") = dynamicTest(name) {
            val seen = try {
                Inspector.checkSealed(header.toString().encodeToByteArray().toBase64Url() + tail, pid.responseKey)
                null
            } catch (e: Refused) {
                e.code
            }
            assertEquals(expected, seen)
        }
        val limit = 1024 * 1024 - good.toString().encodeToByteArray().toBase64Url().length - "..aXY..dGFn".length
        return under("seal", listOf(
            one("good", null),
            // M-jwe-header, M-jwe-kid, M-jwe-enc.
            one("no kid", "inspector_jwe", good.without("kid")),
            one("another kid", "inspector_jwe", good.with("kid", "key-2")),
            one("another enc", "inspector_jwe", good.with("enc", "A128GCM")),
            one("another alg", "inspector_jwe", good.with("alg", "ECDH-ES+A128KW")),
            one("party info", "inspector_jwe", good.with("apu", "YQ")),
            one("compressed", "inspector_jwe", good.with("zip", "DEF")),
            one("a private ephemeral key", "inspector_jwe", good.with("epk/d", "AA")),
            one("an ephemeral key on another curve", "inspector_jwe", good.with("epk/crv", "P-384")),
            one("an ephemeral key of another type", "inspector_jwe", good.with("epk/kty", "OKP")),
            // M-jwe-shape, M-jwe-size.
            one("an encrypted key", "inspector_jwe", tail = ".a2V5.aXY.dGV4dA.dGFn"),
            one("four parts", "inspector_jwe", tail = "..aXY.dGV4dA"),
            one("no tag", "inspector_jwe", tail = "..aXY.dGV4dA."),
            one("at the size limit", null, tail = "..aXY.${"A".repeat(limit)}.dGFn"),
            one("over the size limit", "inspector_jwe", tail = "..aXY.${"A".repeat(limit + 1)}.dGFn"),
        ))
    }
}
