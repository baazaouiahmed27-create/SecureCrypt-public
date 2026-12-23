plugins {
    id("org.jetbrains.kotlin.jvm")
    application
}

kotlin { jvmToolchain(17) }

dependencies {
    implementation(project(":core"))
    implementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    testImplementation("junit:junit:4.13.2")   // Argon2id (same parameters as the Android app)
}

application {
    mainClass.set("com.securecrypt.desktop.MainKt")
    applicationName = "securecrypt"
}
// ./gradlew :desktop:run                       -> opens the window
// ./gradlew :desktop:run --args="encrypt ..."  -> CLI
// ./gradlew :desktop:installDist               -> desktop/build/install/securecrypt/bin/securecrypt(.bat)
// ./gradlew :desktop:distZip                   -> portable zip for Windows/Linux/macOS (needs Java 17+)
