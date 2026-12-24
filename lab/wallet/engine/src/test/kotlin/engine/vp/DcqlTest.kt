// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import org.junit.jupiter.api.DynamicTest
import org.junit.jupiter.api.TestFactory
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

/** Which credential answers a query and which of its claims leave, OpenID4VP 1.0 sections 6 and 7. */
class DcqlTest {
    /** A query the OpenID Foundation conformance suite sends to a wallet. */
    private fun suite(name: String): JsonObject {
        val file = checkNotNull(javaClass.getResource("/dcql/vp1final-wallet-$name.json"))
        return Json.parseToJsonElement(file.readText()).jsonObject
    }

    private fun Wallet.select(query: JsonObject) = Dcql.select(Dcql.parse(query), store.read(), null)

    /** The places of everything selectively disclosable that would leave for the one credential answered. */
    private fun Wallet.leaves(query: JsonObject) = select(query).single().leaves.map { it.location }.toSet()

    private fun Wallet.unmet(query: JsonObject) {
        assertEquals("dq_not_met", assertFailsWith<Refused> { select(query) }.code)
    }

    private fun places(vararg paths: String) = paths.map { path -> path.split('/').map { it.toIntOrNull() ?: it } }.toSet()
    private fun elements(vararg names: String) = names.map { listOf(MDL_NAMESPACE, it) }.toSet()
    private fun held(name: String) = obj("id" to "absent", "path" to arr(name))

    private val pid = Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS) }
    private val mdl = Wallet().apply { addMdoc(MDL_ELEMENTS) }
    private val claims = "credentials/0/claims"

    // Twin claimNotInCredential. M-overdisclose: every disclosure is sent.
    @Test
    fun pidDefault() = assertEquals(places("given_name", "family_name"), pid.leaves(suite("eudi-pid")))

    private val nationalities = arrayOf("nationalities", "nationalities/0", "nationalities/1")
    private val birthPlace = arrayOf(
        "place_of_birth", "place_of_birth/locality", "place_of_birth/region", "place_of_birth/country",
    )
    private val mandatory = arrayOf(
        "family_name", "given_name", "birthdate", *birthPlace, *nationalities, "issuing_authority", "issuing_country",
    )

    // Twin of each other. M-second-option: the last satisfiable set is used.
    @Test
    fun pidAllMandatory() {
        val query = suite("eudi-pid-all-mandatory")
        assertEquals(places(*mandatory, "picture"), pid.leaves(query))
        val withoutPicture = Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS.without("picture")) }
        assertEquals(places(*mandatory), withoutPicture.leaves(query))
    }

    // Twin pidDefault. M-overdisclose.
    @Test
    fun pidFewer() = assertEquals(places("given_name"), pid.leaves(suite("eudi-pid").without("$claims/1")))

    // Twin pidNationalitiesAll. M-index-as-null: an index selects every element.
    @Test
    fun pidNationalitiesFirst() =
        assertEquals(places("nationalities", "nationalities/0"), pid.leaves(suite("eudi-pid-nationalities-first")))

    // Twin pidNationalitiesFirst. M-null-as-zero: null selects the first element.
    @Test
    fun pidNationalitiesAll() = assertEquals(places(*nationalities), pid.leaves(suite("eudi-pid-nationalities-all")))

    // Twin of each other. M-claimsets-union: every satisfiable set is sent.
    @Test
    fun pidPlaceOfBirthMember() {
        val query = suite("eudi-pid-place-of-birth-member")
        assertEquals(places("place_of_birth", "place_of_birth/locality"), pid.leaves(query))
        Wallet().apply { addSdJwt(PID_TYPE, PID_CLAIMS.without("place_of_birth")) }.unmet(query)
    }

    // Twin pidDefault. M-no-claims-all: a query without claims asks for all of them.
    @Test
    fun pidNoClaims() = assertEquals(emptySet(), pid.leaves(suite("eudi-pid").without(claims)))

    private fun withOther(required: Boolean): JsonObject {
        val other = suite("eudi-pid").at("credentials/0") as JsonObject
        return suite("eudi-pid").with("credentials/1", other.with("id", "other").with("meta/vct_values", arr("urn:example:none")))
            .with(
                "credential_sets",
                arr(obj("options" to arr(arr("my_credential"))), obj("options" to arr(arr("other")), "required" to required)),
            )
    }

    // Twin of each other. M-optional-required, M-partial-set.
    @Test
    fun credentialSets() {
        assertEquals(listOf("my_credential"), pid.select(withOther(required = false)).map { it.query.id })
        pid.unmet(withOther(required = true))
    }

    // Twin pidDefault. M-partial: the credential is returned without the claim.
    @Test
    fun claimNotInCredential() = pid.unmet(suite("eudi-pid").with("$claims/2", held("not_held")))

    // Twin mdlClaimNotHeld. M-overdisclose.
    @Test
    fun mdlDefault() = assertEquals(elements("family_name", "given_name"), mdl.leaves(suite("mdl")))

    // Twin mdlDefault. M-partial.
    @Test
    fun mdlClaimNotHeld() = mdl.unmet(suite("mdl").with("$claims/2", obj("path" to arr(MDL_NAMESPACE, "not_held"))))

    // Twin mdlDefault. M-overdisclose: age_over_18 and age_in_years are held and not asked for.
    @Test
    fun mdlAllMandatory() = assertEquals(
        elements(
            "family_name", "given_name", "birth_date", "issue_date", "expiry_date", "issuing_country", "issuing_authority",
            "document_number", "portrait", "driving_privileges", "un_distinguishing_sign",
        ),
        mdl.leaves(suite("mdl-all-mandatory")),
    )

    // Twin of each other. M-claimsets-union.
    @Test
    fun mdlAgeOver18() {
        val query = suite("mdl-age-over-18")
        assertEquals(elements("age_over_18"), mdl.leaves(query))
        val without = Wallet().apply { addMdoc(MDL_ELEMENTS - "age_over_18") }
        assertEquals(elements("age_in_years"), without.leaves(query))
    }

    // Twin mdlDefault. M-no-claims-all.
    @Test
    fun mdlNoClaims() = assertEquals(emptySet(), mdl.leaves(suite("mdl").without(claims)))

    // M-option-first-id: an option is met by the first of its queries alone.
    @Test
    fun anOptionNeedsEveryQueryItNames() {
        val query = withOther(required = false).with("credential_sets", arr(obj("options" to arr(arr("my_credential", "other")))))
        pid.unmet(query)
        val both = query.with("credentials/1/meta/vct_values", arr(PID_TYPE))
        assertEquals(listOf("my_credential", "other"), pid.select(both).map { it.query.id })
    }

    // M-vct-first-only: only the first type of the list is looked for.
    @Test
    fun anyTypeOfTheList() {
        val query = suite("eudi-pid").with("credentials/0/meta/vct_values", arr("urn:example:none", PID_TYPE))
        assertEquals(places("given_name", "family_name"), pid.leaves(query))
    }

    // Section 6.1.1.1: any certificate in the chain may be the one the authority issued.
    // M-aki-leaf-only, M-x5chain-first, M-x5chain-single.
    @Test
    fun anAuthorityAboveTheSigner() {
        val root = arr(obj("type" to "aki", "values" to arr(keyId(Pki.issuerRoot))))
        val chains = Wallet().apply {
            add("dc+sd-jwt", PID_TYPE) {
                issueSdJwt(PID_TYPE, it, PID_CLAIMS, chain = listOf(Pki.sdJwtCertificate, Pki.underRoot(Pki.sdJwtCa)))
            }
            add("mso_mdoc", MDL_TYPE) {
                issueMdoc(MDL_TYPE, it, MDL_ELEMENTS, chain = listOf(Pki.documentSignerCertificate, Pki.underRoot(Pki.iaca)))
            }
        }
        for ((name, without) in listOf("eudi-pid" to pid, "mdl" to mdl)) {
            val query = suite(name).with("credentials/0/trusted_authorities", root)
            assertEquals(1, chains.select(query).size, name)
            without.unmet(query)
        }
    }

    // RFC 9901 section 4.1.1: a credential that names no hash uses SHA-256. M-sd-alg-required.
    @Test
    fun noHashNamed() {
        val wallet = Wallet().apply {
            add("dc+sd-jwt", PID_TYPE) { key ->
                val (header, payload, rest) = issueSdJwt(PID_TYPE, key, PID_CLAIMS).split('.', limit = 3)
                val claims = parse(payload.fromBase64Url().decodeToString()).jsonObject.without("_sd_alg")
                listOf(header, claims.toString().encodeToByteArray().toBase64Url(), rest).joinToString(".")
            }
        }
        assertEquals(places("given_name", "family_name"), wallet.leaves(suite("eudi-pid")))
    }

    // Two held credentials answer; the first is offered and the second is named beside it.
    // M-last-held: the last one is offered.
    @Test
    fun severalHeld() {
        val two = Wallet().apply { repeat(2) { addSdJwt(PID_TYPE, PID_CLAIMS) } }
        val match = two.select(suite("eudi-pid")).single()
        assertEquals("credential-1" to listOf("credential-2"), match.credential.ref to match.others.map { it.ref })
    }

    // ------------------------------------------------------------------ claims path pointers

    private val pathType = "https://credentials.example/paths"

    private fun query(vararg claims: JsonObject) = obj(
        "credentials" to arr(
            obj("id" to "q", "format" to "dc+sd-jwt", "meta" to obj("vct_values" to arr(pathType)), "claims" to claims.toList()),
        ),
    )

    private fun parse(text: String): JsonElement = Json.parseToJsonElement(text)

    /** What each claim of [claims] selects from [document], or null where the request cannot be met. */
    private fun selected(document: String, vararg claims: JsonObject): List<Set<JsonElement>>? {
        val wallet = Wallet().apply { addSdJwt(pathType, parse(document).jsonObject) }
        return try {
            wallet.select(query(*claims)).single().claims.map { claim -> claim.selected.map { it.element }.toSet() }
        } catch (e: Refused) {
            assertEquals("dq_not_met", e.code)
            null
        }
    }

    /**
     * The steps of section 7.1.1, one path form a row: the elements they select from the document,
     * or null where they end in an error. The section calls the result a set and gives no order.
     */
    private val forms = listOf(
        // A string selects the key's element.
        Triple("""{"given_name":"Ada"}""", """["given_name"]""", """["Ada"]"""),
        // null selects every element of the arrays selected so far; an index, the one at that place in each.
        Triple("""{"addresses":[{"lines":["x","y"]}]}""", """["addresses",null,"lines",1]""", """["y"]"""),
        Triple("""{"addresses":[{"lines":["x","y"]},{"lines":["z","w"]}]}""", """["addresses",null,"lines",1]""", """["y","w"]"""),
        Triple("""{"a":[[1,2]]}""", """["a",null,1]""", "[2]"),
        Triple("""{"n":["DE","FR"]}""", """["n",0]""", """["DE"]"""),
        Triple("""{"n":["DE","FR"]}""", """["n",null]""", """["DE","FR"]"""),
        Triple("""{"d":[{"x":[1,2]},{"x":[3,4]}]}""", """["d",null,"x",0]""", "[1,3]"),
        Triple("""{"d":[{"x":[1,2]},{"x":[3]}]}""", """["d",null,"x",null]""", "[1,2,3]"),
        Triple("""{"a":[[1,2],[3]]}""", """["a",null,null]""", "[1,2,3]"),
        Triple("""{"a":[[{"t":1}],[{"t":2}]]}""", """["a",null,null,"t"]""", "[1,2]"),
        // A string after null selects the key in each object.
        Triple("""{"d":[{"t":1},{"t":2}]}""", """["d",null,"t"]""", "[1,2]"),
        Triple("""{"d":[{"t":1}]}""", """["d",null,"t"]""", "[1]"),
        Triple("""{"d":[{"x":{"y":1}},{"x":{"y":2}}]}""", """["d",null,"x","y"]""", "[1,2]"),
        Triple("""{"n":[{"t":1}]}""", """["n",0,"t"]""", "[1]"),
        // An object without the key leaves the selection.
        Triple("""{"d":[{"t":1},{"u":2}]}""", """["d",null,"t"]""", "[1]"),
        // An index on something other than an array is an error, and so is a key on something other than an object.
        Triple("""{"n":["DE","FR"]}""", """["n",null,0]""", null),
        Triple("""{"n":[{"t":1},{"t":2}]}""", """["n","t"]""", null),
        Triple("""{"n":["DE",{"t":1}]}""", """["n",null,"t"]""", null),
    )

    @TestFactory
    fun pathForms(): List<DynamicTest> = forms.map { (document, path, expected) ->
        DynamicTest.dynamicTest("$path on $document") {
            val selection = selected(document, obj("path" to parse(path)))
            assertEquals(expected?.let { listOf(parse(it).jsonArray.toSet()) }, selection)
        }
    }

    // Section 7 leaves open whether 1e0 is an integer. Policy: an index is written in digits.
    // Twin: the row for ["n",0]. Mutant: read any number as an index.
    @Test
    fun anIndexIsWrittenInDigits() {
        for (index in listOf("1e0", "1.0")) {
            val query = query(obj("path" to parse("""["n",$index]""")))
            assertEquals("dq_path", assertFailsWith<Refused> { Dcql.parse(query) }.code)
        }
    }

    // ------------------------------------------------------------------ values

    private val list = """{"n":["DE","FR"]}"""
    private fun claim(path: String, vararg values: Any?) = obj("path" to parse(path), "values" to values.toList())
    private fun one(vararg elements: Any?) = listOf(elements.map(::json).toSet())

    // Policy: each selected element is judged alone.
    // M-values-any: one listed element lets every selected one through.
    @Test
    fun valuesJudgeEachElement() {
        assertEquals(one("DE"), selected(list, claim("""["n",null]""", "DE")))
        assertEquals(one("DE", "FR"), selected(list, claim("""["n",null]""", "FR", "DE")))
        assertEquals(one("DE"), selected(list, claim("""["n",0]""", "DE")))
        assertEquals(one("DE"), selected("""{"n":["DE"]}""", claim("""["n",null]""", "DE")))
        assertEquals(one("a"), selected("""{"d":[{"t":"a"},{"t":"b"}]}""", claim("""["d",null,"t"]""", "a")))
        assertEquals(null, selected(list, claim("""["n",null]""", "IT")))
    }

    // Section 6.3: the type has to match as well. M-values-as-text: values are compared as text.
    @Test
    fun valuesMatchByType() {
        val document = """{"text":"1","number":1,"truth":true}"""
        assertEquals(null, selected(document, claim("""["text"]""", 1)))
        assertEquals(null, selected(document, claim("""["number"]""", "1")))
        assertEquals(null, selected(document, claim("""["truth"]""", "true")))
        assertEquals(one(1), selected(document, claim("""["number"]""", "1", 1)))
        assertEquals(one(true), selected(document, claim("""["truth"]""", true)))
    }

    // Section 6.1: a second query for the same claim is ignored, whatever it asks.
    // M-duplicate-must-match: every duplicate has to be met.
    @Test
    fun aSecondQueryForOneClaimIsIgnored() {
        assertEquals(one("DE"), selected(list, claim("""["n",null]""", "DE"), claim("""["n",null]""", "IT")))
        assertEquals(null, selected(list, claim("""["n",null]""", "IT"), claim("""["n",null]""", "DE")))
    }

    // An ignored query is never answered, so a set that names one is never met. The other sets are still
    // tried. M-set-names-ignored: the id of the ignored query stands for the first one.
    @Test
    fun aSetThatNamesAnIgnoredQueryIsNotMet() {
        val wallet = Wallet().apply { addSdJwt(pathType, parse(list).jsonObject) }
        val first = claim("""["n",0]""", "DE").with("id", "a")
        // Another value, the same query again, and any value.
        for (second in listOf(claim("""["n",0]""", "IT"), first, obj("path" to parse("""["n",0]""")))) {
            val query = query(first, second.with("id", "b"))
            fun sets(vararg sets: JsonElement) = query.with("credentials/0/claim_sets", arr(*sets))
            wallet.unmet(sets(arr("b")))
            wallet.unmet(sets(arr("a", "b")))
            assertEquals(places("n", "n/0"), wallet.leaves(sets(arr("b"), arr("a"))))
        }
    }

    // ------------------------------------------------------------------ malformed queries

    // Each is one change from pidDefault, which is accepted. Mutant: drop the check a line names.
    @Test
    fun malformedQueries() {
        val query = suite("eudi-pid")
        val set = "credential_sets"
        for ((code, changed) in listOf(
            "dq_credentials" to json("text"),
            "dq_credentials" to query.with("credentials", obj()),
            "dq_credentials" to query.with("credentials/1", "text"),
            "dq_bound" to query.with("credentials", List(9) { query.at("credentials/0") }),
            "dq_id" to query.with("credentials/0/id", 1),
            "dq_bound" to query.with("credentials/0/id", "a".repeat(65)),
            "dq_meta" to query.with("credentials/0/meta/vct_values", arr()),
            "dq_meta" to query.with("credentials/0/meta/vct_values", arr(1)),
            "dq_path" to query.with(claims, arr()),
            "dq_bound" to query.with(claims, List(65) { obj("path" to arr("c$it")) }),
            "dq_path" to query.with("$claims/0/path", "given_name"),
            "dq_path" to query.with("$claims/0/path/1", -1),
            "dq_bound" to query.with("$claims/0/path", List(9) { "a" }),
            "dq_claim_id" to query.with("$claims/0/id", "a b"),
            "dq_claim_id" to query.with("$claims/0/id", "a").with("$claims/1/id", "a"),
            "dq_values" to query.with("$claims/0/values", arr()),
            "dq_values" to query.with("$claims/0/values", arr(1.5)),
            "dq_values" to query.with("$claims/0/values", arr(null)),
            "dq_bound" to query.with("$claims/0/values", List(33) { it }),
            "dq_claim_sets" to query.with("credentials/0/claim_sets", arr()),
            "dq_claim_set_empty" to query.with("credentials/0/claim_sets", arr(arr("a"), arr())),
            "dq_set" to query.with(set, arr()),
            "dq_set" to query.with(set, arr(obj("options" to arr()))),
            "dq_set" to query.with(set, arr(obj("options" to arr(arr("my_credential")), "required" to "no"))),
            "dq_bound" to query.with(set, arr(obj("options" to List(9) { arr("my_credential") }))),
            "dq_bound" to query.with(set, arr(obj("options" to arr(List(9) { "my_credential" })))),
        )) assertEquals(code, assertFailsWith<Refused>(changed.toString()) { Dcql.parse(changed) }.code, changed.toString())
    }

    // The largest query the bounds admit, one step under each refusal above.
    // Mutant: lower a bound by one.
    @Test
    fun atTheBounds() {
        val claim = obj("path" to List(8) { "a" }, "values" to List(32) { it }, "id" to "a".repeat(64))
        val sixtyFour = listOf(claim) + List(63) { obj("path" to arr("c$it"), "id" to "c$it") }
        val first = (suite("eudi-pid").at("credentials/0") as JsonObject).with("claims", sixtyFour)
            .with("claim_sets", List(16) { List(64) { index -> if (index == 0) "a".repeat(64) else "c${index - 1}" } })
        val query = obj(
            "credentials" to List(8) { first.with("id", "q$it") },
            "credential_sets" to List(8) { obj("options" to List(8) { List(8) { id -> "q$id" } }) },
        )
        assertEquals(8, Dcql.parse(query).credentials.size)
    }
}
