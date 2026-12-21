// SPDX-License-Identifier: MIT

pluginManagement {
    repositories {
        google {
            content {
                includeGroupByRegex("com\\.android.*")
                includeGroupByRegex("com\\.google.*")
                includeGroupByRegex("androidx.*")
            }
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
        // The gomobile AAR (core/libs/appcore.aar), built by scripts/build-core.sh.
        flatDir { dirs("core/libs") }
    }
}

rootProject.name = "sp2p-android"
include(":core", ":app")
