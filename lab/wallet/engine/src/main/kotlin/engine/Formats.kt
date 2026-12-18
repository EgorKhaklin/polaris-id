// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.longOrNull
import org.multipaz.cbor.Bstr
import org.multipaz.cbor.Cbor
import org.multipaz.cbor.CborMap
import org.multipaz.cbor.Tstr
import org.multipaz.cbor.buildCborMap

/**
 * The format interface, per format version: a planner, a builder, an independent inspector and
 * a verifier's input. None of them needs a subject, a serial, a holder signature, an identifier
 * or an online lookup: each is optional in every type below, and the interface requires none.
 * A builder has no transport authority: it returns bytes and sends nothing.
 */
interface FormatVersion {
    val id: String

    /** What will be shown or proved, and what it is bound to; nothing is read from a credential here. */
    fun plan(request: Map<String, String>): Plan

    /** The bytes for [plan], from [material] the caller supplies. */
    fun build(plan: Plan, material: ByteArray): Built

    /** What the bytes alone show, read from the bytes and from nothing else. */
    fun inspect(bytes: ByteArray): Facts

    /** What a verifier is handed: the binding to check and the evidence to check it on. */
    fun verifierInput(bytes: ByteArray): VerifierInput
}

data class Plan(
    val formatId: String,
    val predicate: String,
    val visibleLeaves: List<String>,
    val binding: Map<String, String>,
    val subject: String? = null,
    val serial: String? = null,
    val holderSignature: ByteArray? = null,
    val onlineLookup: String? = null,
)

data class Built(val formatId: String, val bytes: ByteArray)

/** A scoped nullifier: present, and meaningful only within [scope]. */
data class Nullifier(val hex: String, val scope: String)

data class Facts(
    val formatId: String,
    val visibleLeaves: List<String>,
    val binding: Map<String, String>,
    val nullifier: Nullifier?,
    val privacyLimits: List<String>,
    val subject: String? = null,
    val serial: String? = null,
    val holderSignature: ByteArray? = null,
    val onlineLookup: String? = null,
)

data class VerifierInput(val binding: Map<String, String>, val evidence: ByteArray)

object FormatInterface {
    /** The plan fields every format must supply. None: a proof-only format supplies none of them. */
    val REQUIRED_FIELDS: Set<String> = emptySet()

    /** Refuses a plan that lacks a field the interface requires. */
    fun checkPlan(plan: Plan) {
        val supplied = mapOf(
            "subject" to plan.subject,
            "serial" to plan.serial,
            "holderSignature" to plan.holderSignature,
            "onlineLookup" to plan.onlineLookup,
        )
        for (field in REQUIRED_FIELDS) {
            if (supplied[field] == null) {
                throw Refused("required_field", "the interface requires $field; ${plan.formatId} supplies none")
            }
        }
    }
}

/**
 * A membership proof made by the product's existing prover (polaris_zk), carried as its bundle
 * {"proof_hex", "public_inputs"}. The builder wraps the bundle's bytes unread; the inspector
 * parses the built bytes on its own.
 */
object ZkMembership : FormatVersion {
    override val id = "zk-membership/1"

    private val BINDING = listOf("epoch_id", "context_id", "nonce", "scope")
    private val BUNDLE_KEYS = setOf("proof_hex", "public_inputs")

    override fun plan(request: Map<String, String>): Plan {
        val binding = BINDING.associateWith {
            request[it] ?: throw Refused("plan", "a membership proof is bound to $it, and the request names none")
        }
        return Plan(
            formatId = id,
            predicate = "membership in epoch ${binding["epoch_id"]} for context ${binding["context_id"]}",
            visibleLeaves = emptyList(),
            binding = binding,
        )
    }

    override fun build(plan: Plan, material: ByteArray): Built {
        FormatInterface.checkPlan(plan)
        return Built(id, Cbor.encode(buildCborMap {
            put("format", id)
            put("bundle", material)
        }))
    }

    private fun bundle(bytes: ByteArray): JsonObject {
        val map = try {
            (Cbor.decode(bytes) as? CborMap)?.items
        } catch (e: Exception) {
            throw Refused("inspect", "the built bytes are not CBOR: ${e.message}")
        } ?: throw Refused("inspect", "the built bytes are not a map")
        val format = (map[Tstr("format")] as? Tstr)?.value
        if (format != id) throw Refused("inspect", "the built bytes are format $format, not $id")
        val raw = (map[Tstr("bundle")] as? Bstr)?.value ?: throw Refused("inspect", "no bundle in the built bytes")
        return try {
            Json.parseToJsonElement(raw.decodeToString()) as? JsonObject
        } catch (e: Exception) {
            throw Refused("inspect", "the bundle is not JSON: ${e.message}")
        } ?: throw Refused("inspect", "the bundle is not a JSON object")
    }

    override fun inspect(bytes: ByteArray): Facts {
        val bundle = bundle(bytes)
        val inputs = bundle["public_inputs"] as? JsonObject ?: throw Refused("inspect", "the bundle has no public inputs")
        fun number(name: String): String =
            (inputs[name] as? JsonPrimitive)?.longOrNull?.toString()
                ?: throw Refused("inspect", "the public inputs have no number $name")
        val nullifierHex = (inputs["nullifier_hex"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        fun text(name: String): String? = (bundle[name] as? JsonPrimitive)?.content
        return Facts(
            formatId = id,
            // Anything the bundle carries beside the proof and its public inputs would be shown.
            visibleLeaves = (bundle.keys - BUNDLE_KEYS).sorted(),
            binding = BINDING.associateWith { number(it) },
            nullifier = nullifierHex?.let { Nullifier(it, number("scope")) },
            privacyLimits = listOf(
                "the nullifier is the same for the same member, scope and epoch: a relying party can link " +
                    "two presentations within one scope and epoch",
            ),
            subject = text("subject"),
            serial = text("serial"),
            holderSignature = text("holder_signature")?.encodeToByteArray(),
            onlineLookup = text("online_lookup"),
        )
    }

    override fun verifierInput(bytes: ByteArray): VerifierInput {
        val facts = inspect(bytes)
        val raw = ((Cbor.decode(bytes) as CborMap).items[Tstr("bundle")] as Bstr).value
        return VerifierInput(facts.binding, raw)
    }
}
