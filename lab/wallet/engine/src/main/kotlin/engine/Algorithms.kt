// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import org.multipaz.crypto.Algorithm
import org.multipaz.crypto.EcCurve
import org.multipaz.crypto.EcPublicKey
import org.multipaz.crypto.MlDsaPublicKey
import org.multipaz.crypto.PublicKey

/** A profile admits some rows. HAIP admits ES256 only; the lab admits both. */
enum class Profile { HAIP, LAB }

/**
 * One algorithm the engine signs and verifies with. The rows are data; the code that reads them
 * (which row a key is, what a header must say, what a profile admits) is below and in Dispatcher.
 *
 * @property name the row's name.
 * @property jose the JWS `alg` the row writes and requires.
 * @property cose the COSE `alg` (protected label 1) the row writes and requires.
 * @property keyAlgorithm the fully specified algorithm a key of this row is created with in the secure area.
 * @property profiles the profiles that admit the row.
 */
data class Row(
    val name: String,
    val jose: String,
    val cose: Int,
    val keyAlgorithm: Algorithm,
    val profiles: Set<Profile>,
)

object Algorithms {
    /** The table. */
    val ROWS: List<Row> = listOf(
        Row("ES256", "ES256", -7, Algorithm.ESP256, setOf(Profile.HAIP, Profile.LAB)),
        Row("ML-DSA-65", "ML-DSA-65", -49, Algorithm.ML_DSA_65, setOf(Profile.LAB)),
    )

    fun named(name: String): Row =
        ROWS.firstOrNull { it.name == name } ?: throw Refused("unknown_algorithm", "no row named $name")

    /** The row a public key belongs to: the key decides, never a header (door 7.3). */
    fun forKey(key: PublicKey): Row = when {
        key is EcPublicKey && key.curve == EcCurve.P256 -> named("ES256")
        key is MlDsaPublicKey && key.algorithm == Algorithm.ML_DSA_65 -> named("ML-DSA-65")
        else -> throw Refused("key_unsupported", "a ${key::class.simpleName} key is in no row of the table")
    }

    /** The row a secure-area key was created for. */
    fun forKeyAlgorithm(algorithm: Algorithm): Row =
        ROWS.firstOrNull { it.keyAlgorithm == algorithm }
            ?: throw Refused("key_unsupported", "a key created for $algorithm is in no row of the table")

    /** What a profile advertises: the JWS and COSE labels of the rows it admits, from [rows] alone. */
    fun advertised(profile: Profile, rows: List<Row> = ROWS): Advertised {
        val admitted = rows.filter { profile in it.profiles }
        return Advertised(jose = admitted.map { it.jose }, cose = admitted.map { it.cose })
    }
}

data class Advertised(val jose: List<String>, val cose: List<Int>)

/** A refusal with a name the caller can test for. */
class Refused(val code: String, message: String) : Exception("$code: $message")
