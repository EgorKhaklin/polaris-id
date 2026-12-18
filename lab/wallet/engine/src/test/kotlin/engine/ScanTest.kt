// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Item (c): two library functions are not used by the engine. Two witnesses, each able to catch a
 * use alone: a scan of every .kt and .kts file under the engine, and javap over the compiled classes.
 * The names are built from parts so this file does not name them.
 */
class ScanTest {
    private val names = listOf("uriScheme" + "Presentment", "getPrivate" + "Key")

    @Test
    fun noSourceFileNamesEither() {
        val root = File(property("engine.project"))
        val files = root.walkTopDown()
            .onEnter { it.name !in setOf("build", ".gradle", ".kotlin") }
            .filter { it.isFile && (it.name.endsWith(".kt") || it.name.endsWith(".kts")) }
            .toList()
        assertTrue(files.size >= 10, "the scan read ${files.size} files: $files")
        val hits = files.flatMap { file ->
            file.readLines().withIndex().filter { (_, line) -> names.any { it in line } }
                .map { (i, line) -> "${file.relativeTo(root)}:${i + 1}: ${line.trim()}" }
        }
        assertEquals(emptyList(), hits)
    }

    @Test
    fun noCompiledClassInvokesEither() {
        val classes = property("engine.classes").split(File.pathSeparator).map(::File)
            .flatMap { dir -> dir.walkTopDown().filter { it.isFile && it.name.endsWith(".class") }.toList() }
        assertTrue(classes.size >= 10, "javap read ${classes.size} classes")
        val javap = File(File(property("engine.java")).parentFile, "javap").absolutePath
        val process = ProcessBuilder(listOf(javap, "-c", "-p") + classes.map { it.absolutePath }).redirectErrorStream(true).start()
        val out = process.inputStream.bufferedReader().readText()
        assertTrue(process.waitFor(120, TimeUnit.SECONDS) && process.exitValue() == 0, "javap failed: ${out.take(500)}")
        assertTrue("invokestatic" in out || "invokevirtual" in out, "javap printed no invoke instruction")
        val hits = out.lines().filter { line -> line.contains("invoke") && names.any { "$it:" in line || ".$it" in line } }
        assertEquals(emptyList(), hits)
    }
}
