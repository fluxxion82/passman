plugins {
    id("passman.kmp.android")
    id("passman.test")
}

kotlin {
    applyDefaultHierarchyTemplate()
    android {
        namespace = "ai.passman.pgp"
    }
    jvm()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        val commonMain = getByName("commonMain") {
            dependencies {
                implementation(project(":data:crypto"))
                implementation(project(":domain"))
                implementation(project(":logging:logger"))
                implementation(libs.kotlinx.coroutines.core)
            }
        }

        val jvmAndAndroidMain = create("jvmAndAndroidMain") {
            dependsOn(commonMain)
            dependencies {
                implementation(libs.kotlinx.datetime)
                implementation(libs.bundles.bouncycastle)
            }
        }
        getByName("androidMain") { dependsOn(jvmAndAndroidMain) }
        getByName("jvmMain") { dependsOn(jvmAndAndroidMain) }

        getByName("jvmTest") {
            dependencies {
                implementation(libs.kotlinx.coroutines.test)
                implementation(libs.javax.inject)
            }
        }
    }
}

// projectTest collects all Test tasks. Keep external GnuPG entirely opt-in.
val interopTests = "ai.passman.pgp.interop.*"
tasks.withType<Test>().configureEach {
    if (name == "jvmTest") filter.excludeTestsMatching(interopTests)
}
if (providers.gradleProperty("pgpInterop").orNull == "true") {
    tasks.register<Test>("gpgInteropTest") {
        group = "verification"
        description = "Exchange signed and encrypted messages with GnuPG in temporary homes."
        val jvmTests = tasks.named<Test>("jvmTest").get()
        testClassesDirs = jvmTests.testClassesDirs
        classpath = jvmTests.classpath
        filter {
            includeTestsMatching(interopTests)
            isFailOnNoMatchingTests = true
        }
        // Always exercise the installed gpg, even if JVM inputs are unchanged.
        outputs.upToDateWhen { false }
        outputs.doNotCacheIf("External GnuPG and freshly generated keys") { true }
        testLogging.events("passed", "failed", "skipped")
    }
}
