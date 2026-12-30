// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package org.polarisid.lab.wallet

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonPrimitive

/** The engine's view in a person's words. A name without a word of its own is shown as it is, never left out. */
object Words {
    /** One line of the consent screen. */
    class Line(val label: String, val value: String, val kept: Boolean)

    private val names = mapOf(
        "given_name" to "First name", "family_name" to "Last name", "birthdate" to "Date of birth", "birth_date" to "Date of birth",
        "place_of_birth" to "Place of birth", "nationalities" to "Nationalities", "issuing_authority" to "Issued by",
        "issuing_country" to "Issuing country", "issue_date" to "Issued on", "expiry_date" to "Valid until", "picture" to "Picture",
        "portrait" to "Picture", "document_number" to "Document number", "driving_privileges" to "Vehicles you may drive",
        "vehicle_category_code" to "Vehicle category",
        "un_distinguishing_sign" to "Country sign", "signature_usual_mark" to "Signature", "age_in_years" to "Age", "locality" to "Town", "region" to "Region", "country" to "Country",
        "address" to "Address", "street_address" to "Street", "postal_code" to "Postal code", "sex" to "Sex", "email" to "Email",
    )
    private val types = mapOf(
        "urn:eudi:pid:1" to "Personal ID", "eu.europa.ec.eudi.pid.1" to "Personal ID", "org.iso.18013.5.1.mDL" to "Driver's license",
    )

    fun type(type: String) = types[type] ?: type

    /** What the verifier asked for, one line for each claim. */
    fun asked(credential: JsonObject): List<Line> = credential.items("asked").map { claim ->
        val values = (claim["values"] as? JsonArray).orEmpty()
        Line(label(claim["path"], credential), values.joinToString(", ") { shown(it, claim, credential) }, claim["intent_to_retain"] == JsonPrimitive(true))
    }

    /** What leaves beside it, because the ID cannot be shown without it. */
    fun beside(credential: JsonObject): List<Line> = (credential.items("bundled") + credential.items("always")).map {
        Line(label(it["path"], credential), shown(it["value"] ?: JsonNull, it, credential), false)
    }

    fun technical(credential: JsonObject): List<String> = (credential["technical"] as? JsonArray).orEmpty().map { it.jsonPrimitive.content }

    /** Who asks: the name in the certificate, or its host names, or the page's own address. Never a name the request gives itself. */
    fun verifier(view: JsonObject): String {
        val verifier = view["verifier"] as? JsonObject ?: return view.text("origin")?.substringAfter("://") ?: "?"
        return verifier.text("organization") ?: verifier.text("common_name") ?: hosts(view).ifEmpty { "?" }
    }

    fun hosts(view: JsonObject): String =
        ((view["verifier"] as? JsonObject)?.get("dns_names") as? JsonArray).orEmpty().joinToString(", ") { it.jsonPrimitive.content }

    /** An mdoc holds a picture as bytes, and the view gives those as one long text. */
    private fun shown(value: JsonElement, claim: JsonObject, credential: JsonObject): String {
        val name = (claim["path"] as? JsonArray)?.lastOrNull()?.jsonPrimitive?.content
        val picture = credential.text("format") == "mso_mdoc" && name in setOf("portrait", "signature_usual_mark")
        return if (picture && value is JsonPrimitive && value.isString) picture(value.content) else value(value)
    }

    private fun picture(text: String) = "a picture (${text.length} characters)"

    fun value(value: JsonElement): String = when (value) {
        is JsonNull -> "none"
        is JsonPrimitive -> when {
            value.isString && value.content.startsWith("data:image/") -> picture(value.content)
            !value.isString && value.booleanOrNull != null -> if (value.booleanOrNull == true) "yes" else "no"
            else -> value.content
        }
        is JsonArray -> value.joinToString(", ") { value(it) }
        is JsonObject -> value.entries.joinToString("; ") { (name, member) -> "${name(name)}: ${value(member)}" }
    }

    /** An mdoc's path starts with its namespace, which is the same for the whole ID and is left off when it is the type's own. */
    private fun label(path: JsonElement?, credential: JsonObject): String {
        val steps = (path as? JsonArray).orEmpty().map { it.jsonPrimitive }
        val own = steps.size > 1 && credential.text("format") == "mso_mdoc" && credential.text("type").orEmpty().startsWith(steps[0].content)
        return (if (own) steps.drop(1) else steps).joinToString(", ") { step ->
            when {
                step is JsonNull -> "all"
                step.isString -> name(step.content)
                else -> "number ${step.content.toIntOrNull()?.plus(1) ?: step.content}"
            }
        }
    }

    fun name(name: String) = names[name] ?: age(name) ?: name
    private fun age(name: String) = Regex("age_over_(\\d+)").matchEntire(name)?.let { "Over ${it.groupValues[1].toInt()}" }
    private fun JsonObject.items(name: String) = (this[name] as? JsonArray).orEmpty().map { it as JsonObject }

    /** Why nothing left after a yes. The code stands beside it on the screen. */
    fun nothingSent(code: String?): Int = when {
        code == "unlock_refused" -> R.string.over_unlock_note
        code == "grant_expired" || code == "ro_time_at_grant" -> R.string.over_late_note
        code.orEmpty().startsWith("inspector_") -> R.string.over_wrong_note
        else -> R.string.over_nothing_note
    }

    /** Why a request was refused. The code stands beside it on the screen. */
    fun refusal(code: String, picked: Boolean): Int = when {
        code == "no_anchor" -> R.string.refused_no_anchor
        code.startsWith("page_") || code == "dc_origin" -> R.string.refused_caller
        code.startsWith("eo_") -> R.string.refused_other_site
        code == "dq_not_met" || code == "kb_alg_unsupported" -> if (picked) R.string.refused_not_picked else R.string.refused_not_held
        code == "url_prefix" || code.startsWith("ci_") -> R.string.refused_sender
        code.startsWith("url_") -> R.string.refused_link
        code.startsWith("fetch_") -> R.string.refused_fetch
        code == "ro_signature" -> R.string.refused_signature
        code in setOf("ro_chain", "ro_cert_validity", "ro_leaf_self_signed") -> R.string.refused_unknown
        code == "ro_time" -> R.string.refused_time
        else -> R.string.refused_other
    }
}
