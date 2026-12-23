// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine.vp

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

sealed interface Selection
data class Selected(val elements: List<JsonElement>) : Selection
data class ProcessingError(val reason: String) : Selection

/** A selected element and where it stands: the object names and array indexes from the root. */
data class Located(val location: List<Any>, val element: JsonElement)

object ClaimsPath {
    /** OpenID4VP 1.0 section 7.1.1. Every component acts on the entire preceding selection, in order. */
    fun selectJson(root: JsonObject, path: JsonArray): Selection = try {
        Selected(locate(root, path).map { it.element })
    } catch (e: PathException) {
        ProcessingError(e.reason)
    }

    class PathException(val reason: String) : Exception(reason)

    /** [selectJson] with each element's place. Throws where that returns a processing error. */
    fun locate(root: JsonObject, path: JsonArray): List<Located> {
        if (path.isEmpty()) throw PathException("empty_path")
        var selected = listOf(Located(emptyList(), root))
        for (component in path) {
            val next = mutableListOf<Located>()
            when {
                component is JsonPrimitive && component.isString -> {
                    for ((place, element) in selected) {
                        val obj = element as? JsonObject ?: throw PathException("expected_object")
                        obj[component.content]?.let { next.add(Located(place + component.content, it)) }
                    }
                }
                component === JsonNull -> {
                    for ((place, element) in selected) {
                        val array = element as? JsonArray ?: throw PathException("expected_array")
                        array.forEachIndexed { index, item -> next.add(Located(place + index, item)) }
                    }
                }
                else -> {
                    val index = indexOfComponent(component) ?: throw PathException("invalid_component")
                    for ((place, element) in selected) {
                        val array = element as? JsonArray ?: throw PathException("expected_array")
                        array.getOrNull(index)?.let { next.add(Located(place + index, it)) }
                    }
                }
            }
            selected = next
        }
        return selected.ifEmpty { throw PathException("empty_selection") }
    }

    /** Whether [component] is one a path may hold: a string, null or a non-negative integer. */
    fun isComponent(component: JsonElement): Boolean =
        component === JsonNull || (component as? JsonPrimitive)?.isString == true || indexOfComponent(component) != null

    private fun indexOfComponent(component: JsonElement): Int? {
        val digits = (component as? JsonPrimitive)?.content ?: return null
        if (digits.isEmpty() || digits.any { it !in '0'..'9' }) return null
        // An integer that overflows Int is outside every JsonArray.
        return digits.toIntOrNull() ?: Int.MAX_VALUE
    }

    /** OpenID4VP 1.0 sections 7.2 and 7.2.1. The namespace precedes the data element identifier. */
    fun checkMdoc(path: JsonArray): Pair<String, String>? {
        if (path.size != 2) return null
        val (namespace, identifier) = path.map {
            (it as? JsonPrimitive)?.takeIf { value -> value.isString }?.content ?: return null
        }
        return namespace to identifier
    }
}
