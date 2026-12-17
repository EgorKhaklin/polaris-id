// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// A probe on Multipaz 0.103.0 (Kotlin Multiplatform, its JVM target): the holder signatures of an
// SD-JWT VC presentation and an mdoc DeviceResponse, under ES256 and under ML-DSA-65.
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
    // The key attestation verifier Multipaz adds on the JVM pulls these in; guava as ../wallet pins it.
    constraints {
        implementation("com.google.guava:guava:33.8.0-jre")
    }
    // Multipaz 0.103.0 finds ML-DSA only under org.bouncycastle.pqc.crypto.mldsa, which BC removed in 1.86;
    // 1.85 is the newest release with that package and no OSV advisory as of 2026-12-17.
    // Strictly, not a constraint: a constraint is a floor, so a dependency asking for 1.86 would resolve 1.86.
    implementation("org.bouncycastle:bcprov-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcpkix-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcutil-jdk18on") { version { strictly("1.85") } }
}

kotlin { jvmToolchain(21) }

application { mainClass.set("ProbeKt") }
