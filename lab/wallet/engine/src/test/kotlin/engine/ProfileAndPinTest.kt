// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlinx.coroutines.runBlocking
import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.Crypto
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/** Item (b)'s gates on the pinned classpath, the profiles, and the version pin. */
class ProfileAndPinTest {
    @Test
    fun mlDsa65IsInMultipazsSupportedSetOnThePinnedClasspath() {
        // CryptoJvm.kt l.111-116 at the 0.103.0 tag: empty when the PQC classes are absent.
        assertTrue(Algorithm.ML_DSA_65 in Crypto.supportedMlDsaAlgorithms, "${Crypto.supportedMlDsaAlgorithms}")
    }

    @Test
    fun eachProfileAdvertisesWhatTheTableAdmits() {
        assertEquals(Advertised(jose = listOf("ES256"), cose = listOf(-7)), Algorithms.advertised(Profile.HAIP))
        assertEquals(Advertised(jose = listOf("ES256", "ML-DSA-65"), cose = listOf(-7, -49)), Algorithms.advertised(Profile.LAB))
    }

    @Test
    fun whatIsAdvertisedFollowsTheTableItIsGiven() {
        // A different table: ML-DSA-65 admitted by HAIP, and a third row the lab alone admits. Fixed
        // lists equal to today's table would pass the test above and fail this one.
        val other = listOf(
            Algorithms.named("ES256"),
            Algorithms.named("ML-DSA-65").copy(profiles = setOf(Profile.HAIP, Profile.LAB)),
            Row("a third row", "X-THIRD", -65000, Algorithm.ML_DSA_87, setOf(Profile.LAB)),
        )
        assertEquals(Advertised(jose = listOf("ES256", "ML-DSA-65"), cose = listOf(-7, -49)), Algorithms.advertised(Profile.HAIP, other))
        assertEquals(
            Advertised(jose = listOf("ES256", "ML-DSA-65", "X-THIRD"), cose = listOf(-7, -49, -65000)),
            Algorithms.advertised(Profile.LAB, other),
        )
    }

    @Test
    fun theHaipProfileRefusesMlDsa65OutputsByNameAndReadsEs256() = runBlocking {
        val dispatcher = Dispatcher.create()
        val payload = "haip".encodeToByteArray()
        for (format in Format.entries) {
            val ml = dispatcher.newKey("ML-DSA-65")
            val refusal = assertFailsWith<Refused> {
                dispatcher.verify(format, dispatcher.sign(format, payload, ml), dispatcher.publicKey(ml), Profile.HAIP)
            }
            assertEquals("profile_refused", refusal.code)
            assertTrue("ML-DSA-65 is not admitted by the HAIP profile" in refusal.message!!, refusal.message)
            // Its twin, one change: the same output under the lab profile verifies.
            val mlSigned = dispatcher.sign(format, payload, ml)
            assertContentEquals(payload, dispatcher.verify(format, mlSigned, dispatcher.publicKey(ml), Profile.LAB))
            val es = dispatcher.newKey("ES256")
            val esSigned = dispatcher.sign(format, payload, es)
            assertContentEquals(payload, dispatcher.verify(format, esSigned, dispatcher.publicKey(es), Profile.HAIP))
            // The ES256 control's negative twin: the same output under the ML-DSA-65 key, refused at the
            // profile before anything else is read.
            val crossed = assertFailsWith<Refused> { dispatcher.verify(format, esSigned, dispatcher.publicKey(ml), Profile.HAIP) }
            assertEquals("profile_refused", crossed.code)
        }
    }

    private val bouncyCastle = listOf("bcprov-jdk18on", "bcpkix-jdk18on", "bcutil-jdk18on")

    private fun versionsOf(classpath: String, artifact: String): Set<String> =
        classpath.split(File.pathSeparator).map { File(it).name }
            .filter { it.startsWith("$artifact-") && it.endsWith(".jar") }
            .map { it.removePrefix("$artifact-").removeSuffix(".jar") }.toSet()

    @Test
    fun theResolvedVersionsAreThePinnedOnes() {
        // The test JVM's classpath and the one the engine JVM runs on (runEngine's default).
        for ((name, classpath) in listOf("java.class.path" to System.getProperty("java.class.path"), "engine.classpath" to property("engine.classpath"))) {
            assertEquals(setOf("0.103.0"), versionsOf(classpath, "multipaz-jvm"), "multipaz on $name")
            for (bc in bouncyCastle) assertEquals(setOf("1.85"), versionsOf(classpath, bc), "$bc on $name")
        }
    }

    @Test
    fun theRefusalClasspathCarriesBouncyCastle186AndNo185() {
        // Without this, a bc186 configuration that resolved no Bouncy Castle at all would also
        // leave the PQC classes absent, and the refusal test would pass on an absence no release has.
        val classpath = property("engine.classpath.bc186")
        assertEquals(setOf("0.103.0"), versionsOf(classpath, "multipaz-jvm"), "multipaz on engine.classpath.bc186")
        // Set equality: 1.86 present and no other version, 1.85 included.
        for (bc in bouncyCastle) assertEquals(setOf("1.86"), versionsOf(classpath, bc), "$bc on engine.classpath.bc186")
    }
}
