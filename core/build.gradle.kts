plugins { id("org.jetbrains.kotlin.jvm") }

kotlin { jvmToolchain(17) }

dependencies { testImplementation("junit:junit:4.13.2") }

tasks.test {
    // vectors live in ../docs; the working directory of tests is this module
    systemProperty("scf5.vectors", rootProject.file("docs/test-vectors/scf5-v1.txt").path)
}
