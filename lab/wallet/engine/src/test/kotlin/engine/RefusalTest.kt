// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Item (b), door 7.3: with the PQC classes absent (Bouncy Castle 1.86, a real release without the
 * package), an ML-DSA-65 sign request exits with the engine's own code and message and writes
 * nothing. The twin on the pinned 1.85 classpath signs.
 */
class RefusalTest {
    @Test
    fun withBouncyCastle186TheClassesAreAbsentAndMlDsa65IsRefusedByName() {
        val bc186 = property("engine.classpath.bc186")
        val classes = runEngine(listOf("pqc-classes"), classpath = bc186)
        assertEquals(0, classes.exit, classes.stderr)
        val loaded = Json.parseToJsonElement(classes.stdout).jsonObject
        assertEquals(PQC_CLASSES.toSet(), loaded.keys, classes.stdout)
        for (name in PQC_CLASSES) {
            assertEquals("false", loaded[name]!!.jsonPrimitive.content, "Class.forName($name) on the 1.86 classpath")
        }
        for (format in listOf("jws", "cose")) {
            val run = runEngine(listOf("sign", "ML-DSA-65", format), classpath = bc186)
            assertEquals(EXIT_REFUSED, run.exit, "the exit code: ${run.stderr}")
            assertTrue("REFUSED mldsa_unavailable: $MLDSA_UNAVAILABLE" in run.stderr, run.stderr)
            assertEquals("", run.stdout, "a refused sign writes nothing")
        }
    }

    @Test
    fun theTwinOnThePinnedClasspathSigns() {
        val classes = runEngine(listOf("pqc-classes"))
        val loaded = Json.parseToJsonElement(classes.stdout).jsonObject
        for (name in PQC_CLASSES) assertEquals("true", loaded[name]!!.jsonPrimitive.content, name)
        for (format in listOf("jws", "cose")) {
            val run = runEngine(listOf("sign", "ML-DSA-65", format))
            assertEquals(0, run.exit, run.stderr)
            val out = Json.parseToJsonElement(run.stdout).jsonObject
            assertEquals("ML-DSA-65", out["alg"]!!.jsonPrimitive.content)
            assertEquals("AKP", out["public_jwk"]!!.jsonObject["kty"]!!.jsonPrimitive.content)
        }
    }
}
