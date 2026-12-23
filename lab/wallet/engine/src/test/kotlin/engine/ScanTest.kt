// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
package engine

import java.io.File
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * What the engine's code does not do: call two of the library's functions, write a file, or open a
 * connection outside one class. The two functions have two witnesses, each able to catch a use
 * alone: a scan of every .kt and .kts file under the engine, and javap over the compiled classes.
 * Their names are built from parts so this file does not name them.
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

    /** The engine's own sources, without the tests: each line that matches [pattern], outside [allowed]. */
    private fun mainLines(pattern: Regex, allowed: String): List<String> {
        val root = File(property("engine.project"), "src/main/kotlin/engine")
        val files = root.walkTopDown().filter { it.name.endsWith(".kt") }.toList()
        assertTrue(files.size >= 20, "the scan read ${files.size} files: $files")
        return files.filter { it.relativeTo(root).path != allowed }.flatMap { file ->
            file.readLines().filter(pattern::containsMatchIn).map { "${file.relativeTo(root)}: ${it.trim()}" }
        }
    }

    // Of the library the engine uses codecs, keys, signatures, encryption and storage. It builds and checks
    // an answer itself. Mutants in Assembler.kt: an import from another package, and a full name without an import.
    private val packages = "cbor|cose|crypto|mdoc\\.mso|securearea(\\.software)?|storage(\\.ephemeral)?|util"
    private val otherPackages = Regex("org\\.multipaz\\.(?!($packages)\\.([A-Z]|\\w+\\s*$))")

    @Test
    fun theLibrarysPackagesAreAClosedList() {
        assertEquals(emptyList(), mainLines(otherPackages, ""))
        val named = listOf("import org.multipaz.cbor.Cbor", "import org.multipaz.cbor.buildCborMap", "org.multipaz.mdoc.mso.X(1)")
        assertEquals(emptyList(), named.filter(otherPackages::containsMatchIn))
        val others = listOf(
            "import org.multipaz.mdoc.response.DeviceResponse", "import org.multipaz.sdjwt.SdJwt", "import org.multipaz.*",
            "import org.multipaz.cbor.other.Name", "org.multipaz.openid.vp.Response(1)", "org.multipaz.presentment.f()",
        )
        assertEquals(emptyList(), others.filterNot(otherPackages::containsMatchIn))
    }

    // Mutants in Provision.kt: a SecureArea, and a SoftwareSecureArea.
    @Test
    fun twoFilesHoldKeys() {
        val holders = File(property("engine.project"), "src/main/kotlin/engine").walkTopDown()
            .filter { it.name.endsWith(".kt") && Regex("SecureArea\\b").containsMatchIn(it.readText()) }.map { it.name }
        assertEquals(setOf("Dispatcher.kt", "Custody.kt"), holders.toSet())
    }

    private val writes = Regex(
        "\\b(File(Writer|OutputStream)|RandomAccessFile|FileChannel|PrintWriter|createTemp\\w*|Files\\.\\w+|" +
            "(write|append)(Text|Bytes)|startLoggingToFile)\\b|\\b(outputStream|writer|bufferedWriter|printWriter|sink|" +
            "copyTo|copyRecursively|createNewFile)\\(",
    )
    private val connections = Regex(
        "\\b(java\\.net\\.http|URL\\(|URLConnection|toURL|open(Stream|Connection)|\\w*Socket\\(|SocketChannel|getAllByName|ktor)",
    )

    // Mutant: a file written in Session.kt.
    @Test
    fun nothingWritesAFile() = assertEquals(emptyList(), mainLines(writes, ""))

    private val lookups = Regex("\\bgetByName\\(")

    private val client = Regex("HttpsTransport")

    // Mutants: a logo read by its URL in Consent.kt, a host name looked up in LaunchUrl.kt, and a session that
    // judges addresses itself, with the client's name as it is, before a space, or by another name.
    @Test
    fun oneFileOpensConnections() {
        assertEquals(emptyList(), mainLines(connections, "vp/HttpsTransport.kt"))
        // AddressRule hands getByName address literals alone. It would look any other name up.
        assertEquals(emptyList(), mainLines(lookups, "vp/AddressRule.kt"))
        // The engine takes the client as it is, in one place: its rule on addresses has no exception.
        assertEquals(listOf("vp/Session.kt: \"https\" -> HttpsTransport()"), mainLines(client, "vp/HttpsTransport.kt"))
    }

    // Mutant: a word boundary is asked for after a parenthesis, or a name is taken out of a pattern.
    @Test
    fun theScansSeeTheUsualCalls() {
        val writing = listOf(
            "f.outputStream().write(b)", "f.outputStream().use {", "val o = f.outputStream()", "f.bufferedWriter().use {",
            "f.bufferedWriter(Charsets.UTF_8)", "f.printWriter()", "f.writer().use {", "path.sink().buffered()", "f.writeText(s)",
            "f.appendBytes(b)", "FileOutputStream(f)", "FileWriter(f)", "PrintWriter(f)", "Files.write(p, b)",
            "Files.newOutputStream(p)", "File.createTempFile(a, b)", "RandomAccessFile(f, a)", "FileChannel.open(p)",
            "f.copyTo(other)", "f.copyRecursively(other)", "f.createNewFile()",
        )
        assertEquals(emptyList(), writing.filterNot(writes::containsMatchIn))
        val connecting = listOf(
            "URL(logo).readText()", "uri.toURL().openStream()", "url.openConnection()", "Socket(host, 443)", "DatagramSocket()",
            "factory.createSocket(host, 443)", "SocketChannel.open()", "InetAddress.getAllByName(host)", "import java.net.http.HttpClient",
        )
        assertEquals(emptyList(), connecting.filterNot(connections::containsMatchIn))
        assertTrue(lookups.containsMatchIn("InetAddress.getByName(host)"))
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
