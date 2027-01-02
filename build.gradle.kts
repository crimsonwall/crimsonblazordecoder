import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.lombok)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Decodes and displays Blazor Pack messages sent over WebSockets in pretty-printed JSON."

// The websocket add-on gives the classes that this add-on compiles against.
// Use -PwebsocketAddonJar=<path> to select a different file.
val websocketAddonJar =
    providers.gradleProperty("websocketAddonJar").getOrElse(
        "${System.getProperty("user.home")}/.ZAP/plugin/websocket-release-38.zap",
    )

zapAddOn {
    addOnName.set("Crimson Blazor Decoder")
    addOnStatus.set(AddOnStatus.BETA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/crimsonblazordecoder")
        extensions {
            register("com.crimsonwall.crimsonblazordecoder.ExtensionCrimsonBlazorDecoder")
        }
        dependencies {
            addOns {
                register("websocket") {
                    version.set(">= 0.1.0")
                }
            }
        }
    }

}

// Stop with a clear message when the websocket add-on file is missing.
tasks.withType<JavaCompile>().configureEach {
    doFirst {
        if (!file(websocketAddonJar).exists()) {
            throw GradleException(
                "Websocket add-on jar not found: $websocketAddonJar. " +
                    "Set -PwebsocketAddonJar=<path> to the websocket add-on .zap file.",
            )
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs = options.compilerArgs + "-Xlint:processing"
    options.compilerArgs = options.compilerArgs - "-Werror"
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly(files(websocketAddonJar))
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")

    testImplementation("org.zaproxy:zap:2.17.0")
    testImplementation(files(websocketAddonJar))
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    testImplementation("org.mockito:mockito-core:5.14.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.2")
}

tasks.test {
    useJUnitPlatform()
    // The tests use in-memory databases and large message lists. The default heap is too small.
    maxHeapSize = "1g"
    // Use a temporary home directory. The tests must not change the real ZAP home.
    val zapTestHome = layout.buildDirectory.dir("test-zap-home").get().asFile
    systemProperty("user.home", zapTestHome.absolutePath)
    systemProperty("crimson.test.zapHome", zapTestHome.absolutePath)
    systemProperty("java.awt.headless", "true")
    doFirst { zapTestHome.mkdirs() }
}

spotless {
    java {
        clearSteps()
        licenseHeader(
            """
            /*
             * Crimson Blazor Decoder - Blazor Pack Decoder for ZAP.
             *
             * Renico Koen / Crimson Wall / 2026.
             *
             * Licensed under the Apache License, Version 2.0 (the "License");
             * you may not use this file except in compliance with the License.
             * You may obtain a copy of the License at
             *
             *     http://www.apache.org/licenses/LICENSE-2.0
             *
             * Unless required by applicable law or agreed to in writing, software
             * distributed under the License is distributed on an "AS IS" BASIS,
             * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
             * See the License for the specific language governing permissions and
             * limitations under the License.
             */
            """.trimIndent(),
        )
    }
}

// Optional MCP support. ZAP loads it only when the MCP add-on is present.
// The MCP add-on file: the property, then the ZAP home, then the copy beside Crimson Assist.
val mcpAddonJar =
    listOfNotNull(
        providers.gradleProperty("mcpAddonJar").orNull,
        "${System.getProperty("user.home")}/.ZAP/plugin/mcp-alpha-0.5.0.zap",
        "../crimsonassist/libs/mcp-alpha-0.5.0.zap",
    ).map { file(it) }.let { files -> files.firstOrNull { it.isFile } ?: files.last() }

if (mcpAddonJar.isFile) {
    zapAddOn {
        manifest {
            extensions {
                register("com.crimsonwall.crimsonblazordecoder.mcp.ExtensionCrimsonBlazorDecoderMcp") {
                    classnames {
                        allowed.set(listOf("com.crimsonwall.crimsonblazordecoder.mcp"))
                    }
                    dependencies {
                        addOns {
                            register("mcp") {
                                version.set(">= 0.5.0")
                            }
                        }
                    }
                }
            }
        }
    }
    dependencies {
        "compileOnly"(files(mcpAddonJar))
    }
} else {
    logger.warn("MCP tools are NOT in this build. Use -PmcpAddonJar=<path of the mcp add-on file>.")
    sourceSets.named("main") {
        java.exclude("com/crimsonwall/crimsonblazordecoder/mcp/**")
    }
}

// The zaproxy plugin also checks the format of each properties file. Gradle caches and build
// output of each level are not source, for example buildSrc/.gradle in a fresh copy.
spotless {
    format("properties") {
        targetExclude(
            "**/Messages_*_*.properties",
            "**/gradle.properties",
            "**/gradle-wrapper.properties",
            "**/.gradle/**",
            "**/build/**",
        )
    }
}
