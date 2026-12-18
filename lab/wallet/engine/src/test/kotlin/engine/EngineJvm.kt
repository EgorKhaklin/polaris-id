// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.fail

/** What one engine JVM run printed and returned, with the two directories it was given. */
data class EngineRun(val exit: Int, val stdout: String, val stderr: String, val home: File, val tmp: File)

/** The test task's system properties, each required: a missing one fails the test, it never skips it. */
fun property(name: String): String =
    System.getProperty(name)?.takeIf { it.isNotEmpty() } ?: fail("the test task sets no $name")

/**
 * Starts `engine.MainKt` in a JVM of its own on [classpath], with user.home and java.io.tmpdir set
 * to fresh empty directories and the JVM's perf-data file off.
 */
fun runEngine(args: List<String>, classpath: String = property("engine.classpath"), stdin: ByteArray = ByteArray(0)): EngineRun {
    val home = Files.createTempDirectory("engine-home").toFile()
    val tmp = Files.createTempDirectory("engine-tmp").toFile()
    val command = listOf(
        property("engine.java"),
        "-Duser.home=${home.absolutePath}",
        "-Djava.io.tmpdir=${tmp.absolutePath}",
        "-XX:-UsePerfData",
        "-cp", classpath,
        "engine.MainKt",
    ) + args
    // Both streams go to files, so a child that fills one pipe cannot hang the test, and the
    // clock starts before anything is read.
    val streams = Files.createTempDirectory("engine-streams").toFile()
    val outFile = File(streams, "stdout")
    val errFile = File(streams, "stderr")
    val process = ProcessBuilder(command).redirectOutput(outFile).redirectError(errFile).start()
    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(120)
    process.outputStream.use { it.write(stdin) }
    if (!process.waitFor(deadline - System.nanoTime(), TimeUnit.NANOSECONDS)) {
        process.destroyForcibly()
        fail("the engine did not finish in 120 s: $command")
    }
    val run = EngineRun(process.exitValue(), outFile.readText(), errFile.readText(), home, tmp)
    streams.deleteRecursively()
    return run
}
