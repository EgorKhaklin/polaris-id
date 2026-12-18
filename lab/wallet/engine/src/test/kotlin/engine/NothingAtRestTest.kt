// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Item (h): slice 1 writes nothing at rest. In the Linux image the JDK takes user.home from the
 * password database and java.io.tmpdir defaults to /tmp whatever HOME and TMPDIR say, so the engine
 * JVM is given both as properties (runEngine), prints both, and both must be empty after a run that
 * makes keys and signs under both algorithms.
 */
class NothingAtRestTest {
    @Test
    fun aFullEmitWritesNothingUnderUserHomeOrTheTempDirectory() {
        val run = runEngine(listOf("emit"))
        assertEquals(0, run.exit, run.stderr)
        val lines = run.stderr.lines()
        assertTrue("user.home=${run.home.absolutePath}" in lines, "the engine's user.home: ${run.stderr}")
        assertTrue("java.io.tmpdir=${run.tmp.absolutePath}" in lines, "the engine's java.io.tmpdir: ${run.stderr}")
        for (dir in listOf(run.home, run.tmp)) {
            val written = dir.walkTopDown().filter { it != dir }.map { it.relativeTo(dir).path }.toList()
            assertEquals(emptyList(), written, "written under $dir")
        }
    }
}
