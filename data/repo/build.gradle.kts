plugins {
    id("passman.kmp.android")
    alias(libs.plugins.kotlin.serialization)
}

kotlin {
    applyDefaultHierarchyTemplate()
    android {
        namespace = "ai.passman.repo"
        // cryptOutputPath resolves against a real Context, and only a device shows whether
        // filesDir/crypt lands beside pgp/ and keystore/ rather than inside them.
        withDeviceTestBuilder {
            sourceSetTreeName = "test"
        }.configure {
            instrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        }
        packaging {
            resources {
                excludes.add("META-INF/INDEX.LIST")
                excludes.add("META-INF/io.netty.versions.properties")
                excludes.add("META-INF/versions/9/OSGI-INF/MANIFEST.MF")
                // BouncyCastle 1.85 ships these in all four artifacts. pickFirst rather
                // than exclude: the licence requires the notice to ship with the binary.
                pickFirsts.add("META-INF/LICENSE.md")
                pickFirsts.add("META-INF/NOTICE.md")
            }
        }
    }
    jvm("desktop")
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        val commonMain = getByName("commonMain") {
            dependencies {
                implementation(project(":data:crypto"))
                implementation(project(":domain"))
                implementation(project(":logging:logger"))
                implementation(project(":k2k"))
                implementation(libs.kotlinx.coroutines.core)
                implementation(libs.kotlinx.datetime)
                implementation(libs.kotlinx.serialization)
                implementation(libs.koin.core)
            }
        }

        getByName("commonTest") {
            dependencies {

            }
        }

        val jvmAndAndroidMain = create("jvmAndAndroidMain") {
            dependencies {
                dependsOn(commonMain)
                implementation(project(":data:pgp"))
                implementation(project(":data:keystore"))
                implementation(project(":data:cache"))

                implementation(libs.bundles.bouncycastle)
            }
        }

        getByName("androidMain") {
            dependencies {
                dependsOn(jvmAndAndroidMain)
                implementation(libs.koin.android)
            }
        }

        getByName("desktopMain") {
            dependencies {
                dependsOn(jvmAndAndroidMain)

            }
        }

        getByName("desktopTest") {
            dependencies {
                implementation(libs.kotlin.test)
            }
        }

        getByName("androidDeviceTest") {
            dependencies {
                implementation(libs.kotlin.test)
                implementation(libs.androidx.test.core)
                implementation(libs.androidx.test.runner)
                implementation(libs.androidx.test.ext.junit)
            }
        }
    }
}
