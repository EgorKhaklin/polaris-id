// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.multipaz.cbor.Tstr
import org.multipaz.sdjwt.SdJwt
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * The view names every value a verifier would read: what it asked for, what the issuer put in the
 * same disclosure, and what every presentation of the credential shows.
 */
class ViewTest {
    private val type = "https://credentials.example/view"
    private val header = arr("alg", "typ", "x5c")
    private val technical = JsonArray(arr("vct", "iss", "iat", "exp", "cnf") + header)

    /** The view of one credential for a request that asks for [asked]; null asks for no claims. */
    private fun view(
        asked: List<JsonObject>?, hidden: JsonObject, plain: JsonObject = obj(), whole: Set<String> = emptySet(),
    ): JsonObject {
        lateinit var credential: String
        val wallet = Wallet().apply {
            add("dc+sd-jwt", type) { holder -> issueSdJwt(type, holder, hidden, plain, whole).also { credential = it } }
        }
        val exchange = Exchange(Templates.eudi(W.W1)).apply {
            set("dcql_query/credentials/0/meta/vct_values", arr(type))
            if (asked == null) remove("dcql_query/credentials/0/claims") else set("dcql_query/credentials/0/claims", asked)
        }
        val viewed = exchange.open(wallet)
        val shown = viewed.view.at("credentials/0") as JsonObject
        checkAgainstAnotherReader(credential, viewed.matches.single(), shown)
        return shown
    }

    /**
     * Multipaz reads the issuer's JWT with the disclosures that would be sent. Every value it finds
     * outside the technical claims is in the view, and the view has no other.
     */
    private fun checkAgainstAnotherReader(credential: String, match: Dcql.Match, shown: JsonObject) {
        val sent = (listOf(credential.substringBefore('~')) + match.leaves.map { checkNotNull(it.raw) }).joinToString("~", postfix = "~")
        val names = (shown.getValue("technical") as JsonArray).toSet()
        val read = runBlocking { SdJwt.fromCompactSerialization(sent) }.getRevealedClaims()
            .filterNot { !it.fromDisclosure && it.path.first() in names }.map { it.value }
        val listed = listOf("bundled", "always").flatMap { group -> (shown.getValue(group) as JsonArray).map { it.at("value") } } +
            (shown.getValue("asked") as JsonArray).flatMap { it.at("values") as JsonArray }.flatMap(::atoms)
        assertEquals(read.map { it.toString() }.sorted(), listed.filterNot(::isBare).map { it.toString() }.sorted())
    }

    private fun atoms(value: JsonElement): List<JsonElement> = when (value) {
        is JsonObject -> value.values.flatMap(::atoms)
        is JsonArray -> value.flatMap(::atoms)
        else -> listOf(value)
    }

    /** An object or array whose members stay hidden. The other reader leaves these out. */
    private fun isBare(value: JsonElement) = value == obj() || value == arr()

    private fun claim(vararg path: Any?) = obj("path" to path.toList())
    private fun asked(path: JsonArray, vararg values: Any?) = obj("path" to path, "values" to values.toList())
    private fun item(value: Any?, vararg path: Any?) = obj("path" to path.toList(), "value" to value)

    private fun JsonObject.check(asked: JsonArray, bundled: JsonArray = arr(), always: JsonArray = arr(), names: JsonArray = technical) {
        assertEquals(asked, this["asked"], "asked for")
        assertEquals(bundled, this["bundled"], "bundled")
        assertEquals(always, this["always"], "always visible")
        assertEquals(names, this["technical"], "technical")
    }

    private val name = obj("given_name" to "Erika")
    private val address = obj("address" to obj("street" to "Main 1", "city" to "Rome"))

    // Twin wholeAddress. M-bundled-unlisted: only the asked values are listed.
    @Test
    fun cityAskedStreetBundled() = view(listOf(claim("address", "city")), address, whole = setOf("address"))
        .check(arr(asked(arr("address", "city"), "Rome")), bundled = arr(item("Main 1", "address", "street")))

    @Test
    fun wholeAddress() = view(listOf(claim("address")), address, whole = setOf("address"))
        .check(arr(asked(arr("address"), address.at("address"))))

    // Twin cityAskedStreetBundled: each member has its own disclosure, so nothing goes along.
    @Test
    fun cityAskedStreetHidden() =
        view(listOf(claim("address", "city")), address).check(arr(asked(arr("address", "city"), "Rome")))

    private val nations = obj("nationalities" to arr("DE", "FR"))
    private val german = obj("path" to arr("nationalities", null), "values" to arr("DE"))

    // M-bundled-unlisted.
    @Test
    fun oneNationalityOfABundle() {
        view(listOf(claim("nationalities", 0)), nations, whole = setOf("nationalities"))
            .check(arr(asked(arr("nationalities", 0), "DE")), bundled = arr(item("FR", "nationalities", 1)))
        view(listOf(german), nations, whole = setOf("nationalities"))
            .check(arr(asked(arr("nationalities", null), "DE")), bundled = arr(item("FR", "nationalities", 1)))
        view(listOf(german), nations).check(arr(asked(arr("nationalities", null), "DE")))
    }

    private val birthdate = obj("birthdate" to "1984-08-12")
    private val birthdateItem = arr(item("1984-08-12", "birthdate"))

    // Twin nothingPlain. M-always-unlisted: claims outside every disclosure are not listed.
    @Test
    fun plainBirthdate() {
        view(listOf(claim("given_name")), name, birthdate).check(arr(asked(arr("given_name"), "Erika")), always = birthdateItem)
        view(null, name, birthdate).check(arr(), always = birthdateItem)
        view(listOf(claim("birthdate")), name, birthdate).check(arr(asked(arr("birthdate"), "1984-08-12")))
    }

    @Test
    fun nothingPlain() {
        view(listOf(claim("given_name")), name).check(arr(asked(arr("given_name"), "Erika")))
        view(null, name).check(arr())
    }

    // Eight top-level names are technical and every other name is personal, sub and jti included.
    // M-technical-open: a name the engine does not know counts as technical.
    @Test
    fun onlyEightNamesAreTechnical() {
        val more = obj("nbf" to 1, "vct#integrity" to "sha256-AAAA", "status" to obj("status_list" to obj("idx" to 7)))
        view(null, name, more).check(arr(), names = JsonArray(technical - header.toSet() + arr("nbf", "vct#integrity", "status") + header))
        for (other in listOf("sub", "jti", "aud", "unknown", "Exp")) {
            view(null, name, obj(other to "value")).check(arr(), always = arr(item("value", other)))
        }
    }

    // An issuer may hide iat and none of the other seven. It is listed when it leaves.
    // M-own-claims-iat: a credential that hides it is refused.
    @Test
    fun aHiddenIssueDate() {
        val hidden = obj("given_name" to "Erika", "iat" to 5)
        val readable = JsonArray(arr("vct", "iss", "exp", "cnf") + header)
        view(null, hidden).check(arr(), names = readable)
        view(listOf(claim("iat")), hidden).check(arr(asked(arr("iat"), 5)), names = readable)
    }

    /** The verifier's names as the view shows them, for a certificate over [subject] and [names]. */
    private fun verifier(subject: String, vararg names: GeneralName): JsonElement {
        val party = Party(subject)
        val leaf = certificate(party, Pki.verifierCa, 9) {
            signs()
            if (names.isNotEmpty()) addExtension(Extension.subjectAlternativeName, false, GeneralNames(names))
        }
        return Exchange(Templates.eudi(W.W1)).apply { identity(leaf, keys = party.keys) }.open(holder).view.getValue("verifier")
    }

    private val holder by lazy { Wallet.full() }

    // One part of a name can carry several attributes, and their order is DER's, not the issuer's.
    // M-name-first-of-part: the first attribute of the part is shown. M-name-last: the last part is.
    @Test
    fun eachNameIsItsOwnAttribute() {
        for ((subject, organization, commonName) in listOf(
            Triple("C=DE, CN=Tax Office+O=Corner Shop GmbH", "Corner Shop GmbH", "Tax Office"),
            Triple("C=DE, CN=Federal Tax Office+O=Corner Shop GmbH", "Corner Shop GmbH", "Federal Tax Office"),
            Triple("O=First Shop, O=Second Shop, CN=One, CN=Two", "First Shop", "One"),
            Triple("C=DE, CN=Tax Office+OU=Counter", null, "Tax Office"),
        )) {
            val shown = obj("organization" to organization, "common_name" to commonName, "dns_names" to arr())
            assertEquals(shown, verifier(subject), subject)
        }
    }

    // M-san-any: every alternative name is listed as a DNS name.
    @Test
    fun onlyDnsNamesAreListed() {
        val shown = verifier(
            "CN=One",
            GeneralName(GeneralName.rfc822Name, "desk@shop.test.example"),
            GeneralName(GeneralName.dNSName, "a.test.example"),
            GeneralName(GeneralName.uniformResourceIdentifier, "https://bank.test.example"),
            GeneralName(GeneralName.dNSName, "b.test.example"),
        )
        assertEquals(arr("a.test.example", "b.test.example"), shown.at("dns_names"))
    }

    // M-technical-anywhere: the names count wherever they stand.
    @Test
    fun technicalNamesDeeperArePersonal() {
        view(null, name, obj("account" to obj("exp" to 5, "status" to "open")))
            .check(arr(), always = arr(item(5, "account", "exp"), item("open", "account", "status")))
        view(listOf(claim("account", "id")), obj("account" to obj("id" to "x", "iss" to "y")), whole = setOf("account"))
            .check(arr(asked(arr("account", "id"), "x")), bundled = arr(item("y", "account", "iss")))
    }

    // A plain object with every member hidden still tells that it is there.
    // M-bare-unlisted: an object left without members is not listed.
    @Test
    fun aBareObjectIsListed() {
        val plain = obj("address" to obj("_sd" to arr("A".repeat(43))))
        view(null, name, plain).check(arr(), always = arr(item(obj(), "address")))
    }

    // Beside mdoc elements only the mobile security object leaves; each element is hidden by a digest.
    // M-mso-unlisted: a member ISO/IEC 18013-5 does not name is not listed.
    @Test
    fun mdocNamesWhatTheSecurityObjectCarries() {
        val names = arr("version", "digestAlgorithm", "docType", "valueDigests", "deviceKeyInfo", "validityInfo", "alg", "x5chain")
        fun shown(more: Map<String, Tstr>) = Wallet().run {
            add("mso_mdoc", MDL_TYPE) { issueMdoc(MDL_TYPE, it, MDL_ELEMENTS, more) }
            Exchange(Templates.waltid(W.W2)).open(this).view.at("credentials/0") as JsonObject
        }
        shown(emptyMap()).checkTechnical(names, arr())
        shown(mapOf("holder" to Tstr("Erika"))).checkTechnical(names, arr(item("Erika", "holder")))
        shown(mapOf("status" to Tstr("x"))).checkTechnical(JsonArray(names + json("status")), arr())
    }

    private fun JsonObject.checkTechnical(names: JsonArray, always: JsonArray) {
        assertEquals(names.toSet(), (getValue("technical") as JsonArray).toSet())
        assertEquals(always, this["always"])
        assertEquals(arr(), this["bundled"])
    }

    // M-digest-partial: the digest covers the asked claims alone.
    @Test
    fun theDigestCoversEveryGroup() {
        val view = view(listOf(claim("given_name")), name, birthdate)
        for (group in listOf("asked", "bundled", "always", "technical")) {
            assertNotEquals(Consent.digest(view), Consent.digest(view.with(group, arr("x"))), group)
        }
    }
}
