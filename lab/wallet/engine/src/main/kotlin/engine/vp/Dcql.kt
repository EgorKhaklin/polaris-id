// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import engine.Refused
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * The Digital Credentials Query Language of OpenID4VP 1.0 section 6: [parse] reads a query and
 * nothing else, and [select] matches it against what the wallet holds.
 */
object Dcql {
    const val SD_JWT = "dc+sd-jwt"
    const val MDOC = "mso_mdoc"

    data class Query(val credentials: List<CredentialQuery>, val sets: List<SetQuery>?)

    data class CredentialQuery(
        val id: String,
        val format: String,
        /** vct_values for an SD-JWT VC, the one doctype_value for an mdoc, empty for any other format. */
        val types: List<String>,
        /** The `aki` values of trusted_authorities, the one type read here; null when the query has none. */
        val authorities: List<String>?,
        /** The sets of claims that would each answer, in the verifier's order. One empty set asks for none; no set, never met. */
        val options: List<List<ClaimQuery>>,
    )

    data class ClaimQuery(val path: JsonArray, val values: JsonArray?, val intentToRetain: Boolean)

    data class SetQuery(val options: List<List<String>>, val required: Boolean)

    // ------------------------------------------------------------------ the query

    fun parse(dcql: JsonElement): Query {
        val query = dcql as? JsonObject ?: throw Refused("dq_credentials", "dcql_query is not an object")
        val entries = objects(query["credentials"], Bounds.CREDENTIAL_QUERIES)
            ?: throw Refused("dq_credentials", "dcql_query.credentials is not a non-empty array of queries")
        val credentials = entries.map(::credential)
        val ids = credentials.map { it.id }
        if (ids.toSet().size != ids.size) throw Refused("dq_id", "two credential queries have the same id")
        val sets = query["credential_sets"]?.let { value ->
            val malformed = Refused("dq_set", "a credential set is malformed or names an unknown credential query")
            (objects(value, Bounds.CREDENTIAL_SETS) ?: throw malformed).map { set ->
                val options = idLists(set["options"], Bounds.SET_OPTIONS, Bounds.OPTION_IDS) ?: throw malformed
                if (options.any { option -> option.any { it !in ids } }) throw malformed
                SetQuery(options, boolean(set["required"], default = true) ?: throw malformed)
            }
        }
        return Query(credentials, sets)
    }

    private fun credential(query: JsonObject): CredentialQuery {
        val id = id(query["id"]) ?: throw Refused("dq_id", "a credential query's id is absent or malformed")
        val meta = query["meta"] as? JsonObject ?: throw Refused("dq_meta", "a credential query has no meta")
        val format = query["format"].text().orEmpty()
        val types = when (format) {
            SD_JWT -> strings(meta["vct_values"])
            MDOC -> meta["doctype_value"].text()?.let(::listOf)
            else -> emptyList()
        } ?: throw Refused("dq_meta", "a credential query's meta does not name a credential type")
        // An authority of another type, or a malformed one, matches no credential.
        val authorities = query["trusted_authorities"]?.let { value ->
            (value as? JsonArray).orEmpty().filterIsInstance<JsonObject>().filter { it["type"].text() == "aki" }
                .flatMap { strings(it["values"]).orEmpty() }
        }
        val claims = query["claims"]?.let { value ->
            (objects(value, Bounds.CLAIMS) ?: throw Refused("dq_path", "claims is not a non-empty array of claim queries"))
                .map { claim(it, format) }
        }
        val ids = claims.orEmpty().mapNotNull { it.first }
        if (ids.toSet().size != ids.size) throw Refused("dq_claim_id", "two claim queries have the same id")
        // Section 6.1: a second query for the same claim is ignored. The holder still sees that it
        // meant to keep the claim.
        val byPath = claims.orEmpty().map { it.second }.groupBy { it.path }
            .mapValues { (_, same) -> same.first().copy(intentToRetain = same.any { it.intentToRetain }) }
        val options = query["claim_sets"]?.let { value ->
            if (claims == null) throw Refused("dq_claim_sets", "claim_sets is present without claims")
            if ((value as? JsonArray).orEmpty().any { it is JsonArray && it.isEmpty() }) {
                throw Refused("dq_claim_set_empty", "a claim set is empty")
            }
            val sets = idLists(value, Bounds.CLAIM_SETS, Bounds.CLAIM_SET_IDS)
                ?: throw Refused("dq_claim_sets", "claim_sets is not a non-empty array of id arrays")
            if (ids.size != claims.size || sets.any { set -> set.any { it !in ids } }) {
                throw Refused("dq_claim_id", "claim_sets names an unknown claim id, or a claim has none")
            }
            // An ignored query is not answered, so a set that names one is never met.
            val kept = claims.distinctBy { it.second.path }.associate { (id, claim) -> id to byPath.getValue(claim.path) }
            sets.filter(kept.keys::containsAll).map { set -> set.map(kept::getValue).distinct() }
        }
        return CredentialQuery(id, format, types, authorities, options ?: listOf(byPath.values.toList()))
    }

    private fun claim(query: JsonObject, format: String): Pair<String?, ClaimQuery> {
        val id = query["id"]?.let { id(it) ?: throw Refused("dq_claim_id", "a claim query's id is malformed") }
        val path = (query["path"] as? JsonArray)?.takeIf { it.isNotEmpty() && it.all(ClaimsPath::isComponent) }
            ?: throw Refused("dq_path", "a claim query's path is absent, empty or malformed")
        bound(path.size, Bounds.PATH_COMPONENTS)
        if (format == MDOC && ClaimsPath.checkMdoc(path) == null) {
            throw Refused("dq_path", "an mdoc claim path is not a namespace and a data element identifier")
        }
        val values = query["values"]?.let { value ->
            (value as? JsonArray)?.takeIf { it.isNotEmpty() && it.all(::isMatchable) }
                ?: throw Refused("dq_values", "values is not a non-empty array of strings, integers and booleans")
        }
        bound(values?.size ?: 0, Bounds.CLAIM_VALUES)
        // Anything but an absent member or false is shown to the holder as an intent to retain.
        val retain = query["intent_to_retain"]
        return id to ClaimQuery(path, values, retain != null && retain != JsonPrimitive(false))
    }

    /** Whether any credential query sets require_cryptographic_holder_binding to false. */
    fun asksForUnbound(dcql: JsonElement?): Boolean =
        ((dcql as? JsonObject)?.get("credentials") as? JsonArray).orEmpty().any {
            (it as? JsonObject)?.get("require_cryptographic_holder_binding") == JsonPrimitive(false)
        }

    private val idCharacters = Regex("[A-Za-z0-9_-]+")

    private fun id(value: JsonElement?): String? =
        value.text()?.takeIf(idCharacters::matches)?.also { bound(it.length, Bounds.ID_CHARS) }

    private fun bound(size: Int, limit: Int) {
        if (size > limit) throw Refused("dq_bound", "dcql_query is over a limit of $limit")
    }

    /** A non-empty array of at most [limit] objects; null when it is anything else. */
    private fun objects(value: JsonElement?, limit: Int): List<JsonObject>? {
        val array = (value as? JsonArray)?.takeIf { it.isNotEmpty() } ?: return null
        bound(array.size, limit)
        return array.map { it as? JsonObject ?: return null }
    }

    private fun strings(value: JsonElement?): List<String>? =
        (value as? JsonArray)?.takeIf { it.isNotEmpty() }?.map { it.text() ?: return null }

    private fun idLists(value: JsonElement?, limit: Int, idLimit: Int): List<List<String>>? {
        val lists = (value as? JsonArray)?.takeIf { it.isNotEmpty() } ?: return null
        bound(lists.size, limit)
        return lists.map { list -> (strings(list) ?: return null).also { bound(it.size, idLimit) } }
    }

    private fun boolean(value: JsonElement?, default: Boolean): Boolean? = when (value) {
        null -> default
        JsonPrimitive(true) -> true
        JsonPrimitive(false) -> false
        else -> null
    }

    private val integer = Regex("-?(?:0|[1-9][0-9]*)")

    private fun isMatchable(value: JsonElement): Boolean = value is JsonPrimitive && value !== JsonNull &&
        (value.isString || value == JsonPrimitive(true) || value == JsonPrimitive(false) || integer.matches(value.content))

    // ------------------------------------------------------------------ the selection

    /** One claim that was asked for and what it selects. */
    data class Claim(val query: ClaimQuery, val selected: List<Located>)

    /** One query answered: the credential, the others that could answer it, and what it would show. */
    data class Match(
        val query: CredentialQuery,
        val credential: Held,
        val others: List<Held>,
        val claims: List<Claim>,
        /** The holder signature's `alg`, as this credential's format writes it. */
        val holderAlg: JsonPrimitive,
    ) {
        val asked get() = claims.flatMap { claim -> claim.selected.map { it.location } }

        /** Everything selectively disclosable that would leave, each once. */
        val leaves: List<Leaf> get() = credential.leaves(asked).distinct()

        /** Everything else the verifier would read. */
        val beside: Beside get() = credential.beside(asked)
    }

    /**
     * What answers [query] from [held], in the query's order: every credential query, or with
     * credential_sets the first option of each required set that can be met. An optional set is
     * not answered, and a request with no other is refused.
     */
    fun select(query: Query, held: List<Held>, formats: JsonObject?): List<Match> {
        val failures = mutableMapOf<String, Refused>()
        val matches = query.credentials.mapNotNull { credential ->
            try {
                match(credential, held, formats)
            } catch (e: Refused) {
                failures[credential.id] = e
                null
            }
        }.associateBy { it.query.id }
        fun unmet(ids: List<String>) = ids.firstNotNullOf { failures[it] }

        val chosen = if (query.sets == null) {
            if (failures.isNotEmpty()) throw unmet(query.credentials.map { it.id })
            matches.keys
        } else {
            query.sets.filter { it.required }.flatMap { set ->
                set.options.firstOrNull { option -> option.all(matches::containsKey) } ?: throw unmet(set.options.first())
            }.toSet().ifEmpty { throw Refused("dq_not_met", "every credential set is optional and none is answered") }
        }
        return matches.filterKeys { it in chosen }.values.toList()
    }

    private fun match(query: CredentialQuery, held: List<Held>, formats: JsonObject?): Match {
        val supported = formats?.get(query.format) as? JsonObject
        val answers = held.mapNotNull { credential ->
            if (credential.format != query.format || credential.type !in query.types) return@mapNotNull null
            if (!listed(supported, credential.issuerAlgList, credential.issuerAlg)) return@mapNotNull null
            if (query.authorities != null && credential.chain.none { X509Trust.authorityKeyId(it) in query.authorities }) {
                return@mapNotNull null
            }
            claims(query, credential)?.let { credential to it }
        }
        if (answers.isEmpty()) throw Refused("dq_not_met", "no held credential answers a query the verifier requires")
        // Every holder key in this profile is on P-256, so the first answer's algorithm is every answer's.
        val (credential, claims) = answers.first()
        val offered = supported?.get(credential.holderAlgList) as? JsonArray
        val alg = if (offered == null) credential.holderAlgs.first() else offered.firstOrNull { it in credential.holderAlgs }
        return Match(
            query, credential, answers.drop(1).map { it.first }, claims,
            alg as? JsonPrimitive ?: throw credential.holderAlgRefusal,
        )
    }

    /** Whether the verifier's list [name] holds [alg], or the verifier has no such list. */
    private fun listed(supported: JsonObject?, name: String, alg: JsonPrimitive): Boolean =
        (supported?.get(name) as? JsonArray)?.contains(alg) ?: true

    /** The claims [credential] would show for [query], or null if it cannot answer it (section 6.4.1). */
    private fun claims(query: CredentialQuery, credential: Held): List<Claim>? = query.options.firstNotNullOfOrNull { option ->
        val answers = option.mapNotNull { answer(it, credential) }
        answers.takeIf { it.size == option.size }
    }

    /**
     * The elements [query] selects that its values allow. Section 6.3 leaves open what values
     * means for a path that selects several; here each is judged alone, so the least leaves.
     */
    private fun answer(query: ClaimQuery, credential: Held): Claim? {
        val selected = credential.select(query.path).orEmpty().filter { query.values == null || it.element in query.values }
        return if (selected.isEmpty()) null else Claim(query, selected)
    }
}
