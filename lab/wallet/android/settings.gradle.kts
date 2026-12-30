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

// The Android Gradle plugin (9.5.3) brings these build tools in older versions, for which OSV lists vulnerabilities. Each
// is set to the version its advisories name as fixed, or a later one. The older ones are not in the app either way. A line
// can go when the plugin brings that version or a later one itself; scripts/polaris-osv-gradle.sh shows whether it does.
// After a change here or in build.gradle.kts, write gradle/verification-metadata.xml anew with an empty GRADLE_USER_HOME:
// gradle --write-verification-metadata sha256 leaves out what Gradle has already read into the folder it uses.
val fixed = mapOf(
    "com.google.guava:guava" to "33.7.2-jre",
    "org.apache.commons:commons-compress" to "1.28.0", // for the commons-lang3 it brings
    "org.apache.httpcomponents:httpclient" to "4.5.14",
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
