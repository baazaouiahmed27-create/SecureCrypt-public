# SecureCrypt for Android

Jetpack Compose app. Minimum Android 8.0 (API 26).

1. Android Studio (Koala or newer) → **File ▸ Open** → select the **repository root** → wait for Gradle sync.
2. Connect a phone with USB debugging (or start an emulator) → **Run ▸ app**.
3. Tests: `./gradlew test`

Release builds require your own signing key in `app/keystore.properties` (see `app/build.gradle.kts`). Never commit it.
