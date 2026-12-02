plugins {
    application
}

group = "ua.mcprotect"
version = "0.2.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.ow2.asm:asm:9.11.1")
    implementation("org.ow2.asm:asm-tree:9.11.1")
    implementation("org.ow2.asm:asm-commons:9.11.1")
    implementation("org.ow2.asm:asm-analysis:9.11.1")
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

application {
    mainClass.set("ua.mcprotect.obfuscator.ProtectGui")
}

tasks.register<JavaExec>("runCli") {
    group = "application"
    description = "Runs the command-line JAR obfuscator."
    classpath = sourceSets.main.get().runtimeClasspath
    mainClass.set("ua.mcprotect.obfuscator.ProtectCli")
    standardInput = System.`in`
}

tasks.jar {
    manifest {
        attributes["Main-Class"] = application.mainClass.get()
    }
}
