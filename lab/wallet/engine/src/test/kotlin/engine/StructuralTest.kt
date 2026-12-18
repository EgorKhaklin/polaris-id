// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlin.reflect.KClass
import kotlin.reflect.full.declaredMemberFunctions
import kotlin.reflect.full.memberProperties
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Item (g), the structural half: no type the format interface returns makes an identifying field
 * mandatory (threat model section 6 rule 2). Every returned type is read by reflection, with the
 * types its properties reach in this package.
 */
class StructuralTest {
    companion object {
        /** The names no returned type may make mandatory (document_number: ISO/IEC 18013-5's mandatory mDL element). */
        val IDENTIFYING_NAMES = listOf(
            "subject", "sub", "serial", "serialNumber", "serial_number", "identifier", "tokenId", "token_id",
            "holderId", "holder_id", "document_number", "documentNumber",
        )

        /** A holder signature may be carried, never required. */
        fun isHolderSignature(name: String) = name.replace("_", "").lowercase().contains("holdersignature")
    }

    private fun reachable(): Set<KClass<*>> {
        val seen = mutableSetOf<KClass<*>>()
        val queue = ArrayDeque(FormatVersion::class.declaredMemberFunctions.mapNotNull { it.returnType.classifier as? KClass<*> })
        while (queue.isNotEmpty()) {
            val type = queue.removeFirst()
            if (type.qualifiedName?.startsWith("engine.") != true || !seen.add(type)) continue
            for (property in type.memberProperties) {
                (property.returnType.classifier as? KClass<*>)?.let(queue::addLast)
                property.returnType.arguments.mapNotNull { it.type?.classifier as? KClass<*> }.forEach(queue::addLast)
            }
        }
        return seen
    }

    @Test
    fun theInterfaceReturnsTheTypesThisTestReads() {
        // A test that read no type would pass with nothing tested.
        assertEquals(setOf("Plan", "Built", "Facts", "VerifierInput", "Nullifier"), reachable().map { it.simpleName }.toSet())
    }

    @Test
    fun noReturnedTypeMakesAnIdentifyingFieldMandatory() {
        val mandatory = reachable().flatMap { type ->
            type.memberProperties
                .filter { (it.name in IDENTIFYING_NAMES || isHolderSignature(it.name)) && !it.returnType.isMarkedNullable }
                .map { "${type.simpleName}.${it.name}" }
        }
        assertEquals(emptyList(), mandatory)
    }

    @Test
    fun theInterfaceRequiresNoPlanField() {
        assertTrue(FormatInterface.REQUIRED_FIELDS.isEmpty(), "${FormatInterface.REQUIRED_FIELDS}")
    }
}
