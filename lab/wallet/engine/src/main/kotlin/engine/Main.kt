// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
//
// The engine's command line. Every command first prints, on stderr, the two places the JVM would
// write to (user.home and java.io.tmpdir), so a test can hold the run to fresh empty directories.
//
//   engine emit                      both formats under both algorithms, as one JSON document
//   engine sign ALG FORMAT           one signature over a fixed payload; exit 4 on a named refusal
//   engine verify PROFILE FORMAT JWK the bytes on stdin under the key in the JWK file
//   engine pqc-classes               whether each class Multipaz loads ML-DSA from is present
//   engine zk-contract E C N S       a membership proof's bundle on stdin through the format interface
//   engine session OPTIONS           one OpenID4VP request, from its URL to the holder's view; ops on
//                                    stdin and events on stdout, one JSON object per line
package engine

import engine.vp.Session
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.multipaz.crypto.PublicKey
import org.multipaz.util.fromBase64Url
import org.multipaz.util.toBase64Url
import java.io.File
import kotlin.system.exitProcess

/** The exit code of a named refusal. */
const val EXIT_REFUSED = 4

/** The exit code of a usage error. */
const val EXIT_USAGE = 2

/** The payload every emitted signature covers. */
val EMIT_PAYLOAD = "polaris wallet engine, slice 1".encodeToByteArray()

/** The classes Multipaz 0.103.0 loads to decide ML-DSA is available (BouncyCastlePqc.kt l.15-21). */
val PQC_CLASSES = listOf(
    "org.bouncycastle.pqc.crypto.mldsa.MLDSAKeyPairGenerator",
    "org.bouncycastle.pqc.crypto.mlkem.MLKEMKeyPairGenerator",
)

fun main(args: Array<String>) {
    System.err.println("user.home=${System.getProperty("user.home")}")
    System.err.println("java.io.tmpdir=${System.getProperty("java.io.tmpdir")}")
    val code = try {
        runBlocking { run(args.toList()) }
    } catch (e: Refused) {
        System.err.println("REFUSED ${e.message}")
        EXIT_REFUSED
    }
    System.out.flush()
    exitProcess(code)
}

private fun usage(): Int {
    System.err.println("usage: engine emit | sign ALG FORMAT | verify PROFILE FORMAT JWKFILE | pqc-classes | zk-contract EPOCH CONTEXT NONCE SCOPE | ${Session.USAGE}")
    return EXIT_USAGE
}

private fun format(name: String): Format = when (name) {
    "jws" -> Format.JWS
    "cose" -> Format.COSE_SIGN1
    else -> throw Refused("usage", "format is jws or cose, not $name")
}

private suspend fun run(args: List<String>): Int {
    when (args.firstOrNull()) {
        "emit" -> {
            val dispatcher = Dispatcher.create()
            val rows = buildJsonArray {
                for (row in Algorithms.ROWS) {
                    val alias = dispatcher.newKey(row.name)
                    val key = dispatcher.publicKey(alias)
                    val jws = dispatcher.sign(Format.JWS, EMIT_PAYLOAD, alias)
                    val cose = dispatcher.sign(Format.COSE_SIGN1, EMIT_PAYLOAD, alias)
                    // The dispatcher's own verdict on what it wrote; the witnesses give theirs.
                    check(dispatcher.verify(Format.JWS, jws, key, Profile.LAB).contentEquals(EMIT_PAYLOAD))
                    check(dispatcher.verify(Format.COSE_SIGN1, cose, key, Profile.LAB).contentEquals(EMIT_PAYLOAD))
                    add(buildJsonObject {
                        put("alg", row.name)
                        put("public_jwk", key.toJwk())
                        put("payload", EMIT_PAYLOAD.toBase64Url())
                        put("jws", jws.decodeToString())
                        put("cose_sign1", cose.toBase64Url())
                    })
                }
            }
            println(buildJsonObject {
                put("multipaz", "0.103.0")
                put("rows", rows)
            })
            return 0
        }
        "sign" -> {
            if (args.size != 3) return usage()
            val dispatcher = Dispatcher.create()
            val alias = dispatcher.newKey(args[1])
            val signed = dispatcher.sign(format(args[2]), EMIT_PAYLOAD, alias)
            println(buildJsonObject {
                put("alg", args[1])
                put("public_jwk", dispatcher.publicKey(alias).toJwk())
                put("payload", EMIT_PAYLOAD.toBase64Url())
                put("signed", signed.toBase64Url())
            })
            return 0
        }
        "verify" -> {
            if (args.size != 4) return usage()
            val profile = when (args[1]) {
                "haip" -> Profile.HAIP
                "lab" -> Profile.LAB
                else -> return usage()
            }
            val key = PublicKey.fromJwk(Json.parseToJsonElement(File(args[3]).readText()) as JsonObject)
            val bytes = System.`in`.readBytes().decodeToString().trim().fromBase64Url()
            val payload = verifyWith(format(args[2]), bytes, key, profile)
            println(buildJsonObject { put("payload", payload.toBase64Url()) })
            return 0
        }
        "pqc-classes" -> {
            println(buildJsonObject {
                for (name in PQC_CLASSES) {
                    put(name, try { Class.forName(name); true } catch (e: ClassNotFoundException) { false })
                }
            })
            return 0
        }
        "zk-contract" -> {
            if (args.size != 5) return usage()
            val request = mapOf("epoch_id" to args[1], "context_id" to args[2], "nonce" to args[3], "scope" to args[4])
            val material = System.`in`.readBytes()
            val plan = ZkMembership.plan(request)
            val built = ZkMembership.build(plan, material)
            // The inspector is given the built bytes and nothing else.
            val facts = ZkMembership.inspect(built.bytes)
            println(buildJsonObject {
                put("format", built.formatId)
                put("predicate", plan.predicate)
                put("built", built.bytes.toBase64Url())
                put("facts", factsJson(facts))
            })
            return 0
        }
        "session" -> return Session.run(args.drop(1), System.`in`) { println(it); System.out.flush() }
        else -> return usage()
    }
}

private fun factsJson(facts: Facts) = buildJsonObject {
    put("visible_leaves", buildJsonArray { facts.visibleLeaves.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) } })
    put("visible_leaf_count", facts.visibleLeaves.size)
    put("binding", buildJsonObject { facts.binding.forEach { (k, v) -> put(k, v) } })
    put("nullifier", facts.nullifier?.let { buildJsonObject { put("present", true); put("hex", it.hex); put("scope", it.scope) } }
        ?: buildJsonObject { put("present", false) })
    put("subject", facts.subject)
    put("serial", facts.serial)
    put("holder_signature", facts.holderSignature?.toBase64Url())
    put("online_lookup", facts.onlineLookup)
    put("privacy_limits", buildJsonArray { facts.privacyLimits.forEach { add(kotlinx.serialization.json.JsonPrimitive(it)) } })
}
