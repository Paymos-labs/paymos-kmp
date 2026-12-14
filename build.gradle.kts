import org.gradle.api.publish.maven.MavenPublication
import org.gradle.api.tasks.bundling.Jar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("multiplatform") version "2.1.21"
    `maven-publish`
}

group = "io.paymos"
version = "1.0.0"

repositories {
    mavenCentral()
}

kotlin {
    jvm {
        compilerOptions {
            jvmTarget.set(JvmTarget.JVM_17)
            freeCompilerArgs.addAll(
                "-Xjdk-release=17",
                "-Xjsr305=strict",
            )
        }
        testRuns.named("test") {
            executionTask.configure {
                useJUnitPlatform()
                testLogging {
                    events("passed", "skipped", "failed")
                }
            }
        }
    }

    js(IR) {
        nodejs {
            testTask {
                useMocha {
                    timeout = "10s"
                }
            }
        }
    }

    sourceSets {
        commonMain {
            dependencies {
                // Zero third-party runtime dependencies: Kotlin stdlib only.
            }
        }
        commonTest {
            dependencies {
                implementation(kotlin("test"))
            }
        }
        jvmMain {
            dependencies {
                // Zero third-party runtime dependencies: JDK 17+ java.net.http only.
            }
        }
        jvmTest {
            dependencies {
                implementation(kotlin("test-junit5"))
            }
        }
        jsMain {
            dependencies {
                // Zero third-party runtime dependencies.
            }
        }
    }
}

tasks.named<Jar>("jvmJar") {
    manifest {
        attributes(
            "Automatic-Module-Name" to "io.paymos.kmp",
            "Implementation-Title" to "Paymos Kotlin Multiplatform SDK",
            "Implementation-Version" to project.version.toString(),
            "Implementation-Vendor" to "Paymos Labs",
        )
    }
}

val generateJavadocHtml = tasks.register("generateJavadocHtml") {
    val outputDir = layout.buildDirectory.dir("generated-javadoc")
    outputs.dir(outputDir)
    doLast {
        val dir = outputDir.get().asFile
        dir.mkdirs()
        dir.resolve("index.html").writeText(
            """
            <!DOCTYPE html>
            <html lang="en">
            <head>
              <meta charset="UTF-8">
              <title>Paymos Kotlin Multiplatform SDK ${project.version}</title>
            </head>
            <body>
              <h1>Paymos Kotlin Multiplatform SDK (${project.version})</h1>
              <p>Official Kotlin Multiplatform (JVM &amp; JS) SDK for the Paymos Merchant API (4 stablecoins: USDT, USDC, USD1, DAI, and gold-backed XAUT).</p>
              <h2>Packages</h2>
              <ul>
                <li><code>io.paymos.kmp</code> &mdash; Pure-Kotlin SHA-256, HMAC-SHA256, canonical request signing, strict RFC 8259 JSON, hardened webhook verification, URL/path security validators, typed errors, canonical Merchant API route builders, and JVM <code>PaymosClient</code>.</li>
              </ul>
              <h2>Documentation</h2>
              <ul>
                <li><a href="https://paymos.io/docs/server-sdks">Paymos Server SDK Documentation</a></li>
                <li><a href="https://paymos.io/docs/webhooks/verify">Webhook Verification Guide</a></li>
                <li><a href="https://paymos.io/docs/errors/codes">Error Codes Reference</a></li>
                <li><a href="https://github.com/Paymos-labs/paymos-kmp">Source Repository</a></li>
              </ul>
            </body>
            </html>
            """.trimIndent() + "\n",
            Charsets.UTF_8,
        )
    }
}

publishing {
    publications.withType<MavenPublication>().configureEach {
        val pubName = name
        val javadocJarTask = tasks.register<Jar>("${pubName}JavadocJar") {
            dependsOn(generateJavadocHtml)
            destinationDirectory.set(layout.buildDirectory.dir("javadoc-jars/$pubName"))
            archiveBaseName.set("${project.name}-$pubName")
            archiveClassifier.set("javadoc")
            from(generateJavadocHtml)
        }
        artifact(javadocJarTask)

        pom {
            name.set("Paymos Kotlin Multiplatform SDK")
            description.set(
                "Official Kotlin Multiplatform (JVM & JS) SDK for the Paymos Merchant API (USDT, USDC, USD1, DAI, and gold-backed XAUT)"
            )
            url.set("https://paymos.io/docs/server-sdks")
            licenses {
                license {
                    name.set("MIT License")
                    url.set("https://opensource.org/licenses/MIT")
                    distribution.set("repo")
                }
            }
            developers {
                developer {
                    id.set("paymos-labs")
                    name.set("Paymos Labs")
                    email.set("support@paymos.io")
                    organization.set("Paymos Labs")
                    organizationUrl.set("https://paymos.io")
                }
            }
            scm {
                url.set("https://github.com/Paymos-labs/paymos-kmp")
                connection.set("scm:git:https://github.com/Paymos-labs/paymos-kmp.git")
                developerConnection.set("scm:git:ssh://git@github.com/Paymos-labs/paymos-kmp.git")
            }
        }
    }

    val stagingDir = providers.gradleProperty("paymos.stagingDir")
        .orElse(layout.buildDirectory.dir("staging-deploy").map { it.asFile.absolutePath })

    repositories {
        maven {
            name = "LocalStaging"
            url = uri(file(stagingDir.get()))
        }
    }
}
