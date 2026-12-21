// SPDX-License-Identifier: MIT

plugins {
    alias(libs.plugins.android.library)
}

val appcoreAar = layout.projectDirectory.file("libs/appcore.aar").asFile
if (!appcoreAar.exists()) {
    throw GradleException(
        "core/libs/appcore.aar is missing. Build it with apps/android/scripts/build-core.sh " +
            "(needs Go, a JDK, ANDROID_HOME and an NDK).",
    )
}

android {
    namespace = "io.zyno.sp2p.core"
    // androidx 2026.12 needs API 37.1; targetSdk stays at 36.
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

dependencies {
    // The gomobile bindings (io.zyno.sp2p.core.appcore.*, go.*). Resolved from
    // the flatDir repository in settings.gradle.kts.
    api(mapOf("name" to "appcore", "ext" to "aar"))
    api(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.kotlin.test.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
