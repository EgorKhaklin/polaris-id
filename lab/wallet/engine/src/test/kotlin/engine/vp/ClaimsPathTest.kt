// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

/** OpenID4VP 1.0 sections 7.1.1 and 7.2.1. Each pair changes one input and checks both outcomes separately. */
class ClaimsPathTest {
    private fun path(text: String) = Json.parseToJsonElement(text).jsonArray

    private fun select(document: String, components: String) =
        ClaimsPath.selectJson(Json.parseToJsonElement(document).jsonObject, path(components))

    private fun selects(document: String, components: String, expected: String) {
        assertEquals(Selected(path(expected).toList()), select(document, components))
    }

    private fun error(document: String, components: String) {
        assertIs<ProcessingError>(select(document, components), components)
    }

    private val credential = """{"given_name":"Ada"}"""

    // OpenID4VP 1.0 section 7 (oid4vp.txt, line 576) requires a non-empty claims path pointer.
    // Mutant: an empty path selects the root.
    @Test
    fun emptyPathIsAProcessingError() {
        error(credential, "[]")
    }

    // Mutant: require at least two components.
    @Test
    fun givenNameSelectsTheClaim() {
        selects(credential, """["given_name"]""", """["Ada"]""")
    }

    // Mutant: treat a string of digits as an index.
    @Test
    fun numericNameSelectsAnExplicitNull() {
        selects("""{"0":null}""", """["0"]""", "[null]")
    }

    private val members = """["a",null,"b"]"""

    // Mutant: skip a selected non-object during member lookup.
    @Test
    fun oneNonObjectFailsMemberLookup() {
        error("""{"a":[{"b":1},0,{"b":2}]}""", members)
    }

    // Mutant: fail the entire selection on a missing key.
    @Test
    fun missingKeyDropsOnlyThatObject() {
        selects("""{"a":[{"b":1},{},{"b":2}]}""", members, "[1,2]")
    }

    private val flatten = """["a",null,null]"""

    // Mutant: skip a selected non-array under null.
    @Test
    fun oneNonArrayFailsExpansion() {
        error("""{"a":[[1],null,[2,1]]}""", flatten)
    }

    // Mutant: remove duplicates from the final selection.
    @Test
    fun expansionPreservesOrderAndDuplicates() {
        selects("""{"a":[[1],[],[2,1]]}""", flatten, "[1,2,1]")
    }

    private val index = """["a",null,1]"""

    // Mutant: skip a selected non-array under an index.
    @Test
    fun oneNonArrayFailsIndexing() {
        error("""{"a":[[1,2],{},[3,4]]}""", index)
    }

    // Mutant: fail the entire selection on an out-of-range index.
    @Test
    fun shortArrayDropsOnlyThatArray() {
        selects("""{"a":[[1,2],[0],[3,4]]}""", index, "[2,4]")
    }

    private val array = """{"a":[7,8]}"""

    // Mutant: default an invalid component to index zero.
    @Test
    fun otherComponentTypesFail() {
        for (part in listOf("-1", "1.5", "true", "false", "{}", "[]")) {
            error(array, """["a",$part]""")
        }
    }

    // Mutant: require a strictly positive index.
    @Test
    fun zeroSelectsFirstElement() {
        selects(array, """["a",0]""", "[7]")
    }

    // Mutant: return Selected with an empty list.
    @Test
    fun emptyFinalSelectionFails() {
        error(array, """["missing"]""")
        error(array, """["a",2]""")
        error(array, """["a",2147483648]""")
        error("""{"a":[]}""", """["a",null]""")
    }

    // Mutant: reject a selection that ends on an array.
    @Test
    fun arrayItselfIsOneSelectedValue() {
        selects(array, """["a"]""", "[[7,8]]")
    }

    // Mutant: allow extra mdoc components.
    @Test
    fun mdocRequiresExactlyTwoComponents() {
        for (components in listOf("[]", """["ns"]""", """["ns","id","extra"]""")) {
            assertNull(ClaimsPath.checkMdoc(path(components)), components)
        }
    }

    // Mutant: accept the content of a non-string primitive.
    @Test
    fun mdocRequiresStringsInBothPositions() {
        for (part in listOf("null", "0", "true", "{}", "[]")) {
            assertNull(ClaimsPath.checkMdoc(path("""[$part,"id"]""")))
            assertNull(ClaimsPath.checkMdoc(path("""["ns",$part]""")))
        }
    }

    // Mutant: swap namespace and data element identifier.
    @Test
    fun mdocReturnsTheTwoStringsInOrder() {
        assertEquals("ns" to "id", ClaimsPath.checkMdoc(path("""["ns","id"]""")))
    }
}
