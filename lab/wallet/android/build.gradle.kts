// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
// The lab wallet as an Android app: the engine's own sources, the phone's key store and unlock, and the screens.
buildscript {
    // The Android plugin compiles Kotlin itself, with 2.2.10 unless a version is named here.
    dependencies { classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.5.0") }
}
plugins {
    id("com.android.application") version "9.5.3"
}

val engine = file("../engine")

android {
    namespace = "org.polarisid.lab.wallet"
    compileSdk = 36
    buildToolsVersion = "36.0.0"
    defaultConfig {
        applicationId = "org.polarisid.lab.wallet"
        minSdk = 34
        targetSdk = 36
        versionCode = 1
        versionName = "lab"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_21
        targetCompatibility = JavaVersion.VERSION_21
    }
    buildFeatures { buildConfig = true }
    // The engine is compiled from where it stands, so the app cannot carry another copy of it.
    sourceSets["main"].kotlin.directories += engine.resolve("src/main/kotlin").path
    sourceSets["androidTest"].kotlin.directories += layout.buildDirectory.dir("engine-fixtures").get().asFile.path
    packaging { resources.excludes += listOf("META-INF/versions/**", "META-INF/*.md", "META-INF/LICENSE*", "META-INF/NOTICE*") }
}

kotlin { jvmToolchain(21) }

// The walk plays issuer and verifier with the engine's own test helpers. X509TrustTest runs on the phone as well, because
// the platform there brings a certificate path validator of its own. No other test of the engine is taken.
val engineFixtures = tasks.register<Sync>("engineFixtures") {
    from(engine.resolve("src/test/kotlin/engine/vp")) { include("Fixtures.kt", "Pki.kt", "Templates.kt", "Outside.kt", "HandBuilt.kt", "Call.kt", "X509TrustTest.kt", "HttpsTransportTest.kt") }
    // The annotation of JUnit 5 that has the JVM keep one instance for all tests. The phone's JUnit 4 makes one for each.
    filesMatching("X509TrustTest.kt") { filter { line -> if ("TestInstance" in line) "" else line } }
    into(layout.buildDirectory.dir("engine-fixtures"))
}
tasks.named("preBuild") { dependsOn(engineFixtures) }

dependencies {
    // The versions the engine pins; its own build file says why.
    implementation("org.multipaz:multipaz:0.103.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    // Drawable.toBitmap, for the icon that the phone's credential service shows.
    implementation("androidx.core:core-ktx:1.15.0")
    // A page's request through the phone's credential service, and what that service is told about this wallet.
    implementation("androidx.credentials:credentials:1.7.0-alpha03")
    implementation("androidx.credentials.registry:registry-provider-play-services:1.0.0-alpha05")
    implementation("androidx.credentials.registry:registry-digitalcredentials-openid:1.0.0-alpha05")
    implementation("org.bouncycastle:bcprov-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcpkix-jdk18on") { version { strictly("1.85") } }
    implementation("org.bouncycastle:bcutil-jdk18on") { version { strictly("1.85") } }

    androidTestImplementation(kotlin("test-junit"))
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.4.1")
}
