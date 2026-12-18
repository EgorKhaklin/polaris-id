// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The wallet engine, slice 1: one dispatcher that signs and verifies JWS and COSE_Sign1 under
// ES256 and ML-DSA-65 on Multipaz 0.103.0 (Kotlin Multiplatform, its JVM target), the format
// interface, and the tests that hold them.
plugins {
    kotlin("jvm") version "2.5.0"
    application
}

repositories {
    mavenCentral()
    google { content { includeGroup("com.android.keyattestation"); includeGroup("androidx.annotation") } }
}

dependencies {
    implementation("org.multipaz:multipaz:0.103.0")
    // The key attestation verifier Multipaz adds on the JVM pulls these in; guava as the probe pins it.
    constraints {
        implementation("com.google.guava:guava:33.8.0-jre")
    }
    // Multipaz 0.103.0 finds ML-DSA only under org.bouncycastle.pqc.crypto.mldsa, which BC removed in 1.86;
    // 1.85 is the newest release with that package and no OSV advisory as of 2026-12-17.
    // Strictly, not a constraint: a constraint is a floor, so a dependency asking for 1.86 would resolve 1.86.
    implementation("org.bouncycastle:bcprov-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcpkix-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcutil-jdk18on") { version { strictly("1.85") } }

    testImplementation(kotlin("test"))
    testImplementation(kotlin("reflect"))
}

// A second classpath for the refusal test (item b): the same engine with Bouncy Castle 1.86, the
// release that no longer has the package Multipaz loads ML-DSA from. A real release, not an edited jar.
val bc186: Configuration by configurations.creating {
    isCanBeConsumed = false
    isCanBeResolved = true
}
dependencies {
    bc186("org.bouncycastle:bcprov-jdk18on:1.86")
    bc186("org.bouncycastle:bcpkix-jdk18on:1.86")
    bc186("org.bouncycastle:bcutil-jdk18on:1.86")
}

kotlin { jvmToolchain(21) }

application { mainClass.set("engine.MainKt") }

tasks.test {
    useJUnitPlatform()
    val main = sourceSets["main"]
    val runtime = main.runtimeClasspath
    val withoutBc = main.output + configurations["runtimeClasspath"].filter { !it.name.startsWith("bc") }
    inputs.files(bc186)
    // What the tests that start an engine JVM of their own need: its java, its two classpaths, the
    // compiled classes javap reads, the sources the scan reads, and the outside ML-DSA-65 vector.
    systemProperty("engine.java", javaLauncher.get().executablePath.asFile.absolutePath)
    systemProperty("engine.classpath", runtime.asPath)
    systemProperty("engine.classpath.bc186", (withoutBc + bc186).asPath)
    systemProperty("engine.classes", main.output.classesDirs.asPath)
    systemProperty("engine.project", projectDir.absolutePath)
    systemProperty("engine.rfc9964", System.getenv("ENGINE_RFC9964") ?: "")
    testLogging { events("passed", "failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
