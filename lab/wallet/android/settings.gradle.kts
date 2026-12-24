// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Egor Khaklin and the Polaris contributors
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}
rootProject.name = "wallet-android"

// The Android Gradle plugin (8.13.2) brings these build tools in older versions, for which OSV lists vulnerabilities. Each
// is set to the version its advisories name as fixed, or a later one. The older ones are not in the app either way. A line
// can go when the plugin brings that version or a later one itself; scripts/polaris-osv-gradle.sh shows whether it does.
val fixed = mapOf(
    "com.google.guava:guava" to "33.7.2-jre",
    "com.google.protobuf" to "3.25.5",
    "io.netty" to "4.1.137.Final",
    "org.apache.commons:commons-compress" to "1.28.0",
    "org.bitbucket.b_c:jose4j" to "0.9.6",
    "org.bouncycastle" to "1.85",
    "org.jdom:jdom2" to "2.0.6.1",
)
gradle.beforeProject {
    for (all in listOf(buildscript.configurations, configurations)) all.configureEach {
        resolutionStrategy.eachDependency {
            (fixed["${requested.group}:${requested.name}"] ?: fixed[requested.group])?.let(::useVersion)
        }
    }
}
