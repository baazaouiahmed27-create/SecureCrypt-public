# SecureCrypt

**English** | [العربية](README.ar.md)

Offline file and text encryption with steganography, for Android, desktop and iOS.

> [!WARNING]
> SecureCrypt has **not had an independent security audit**. Do not rely on it to protect high-risk data. Read [Security status](#security-status) first.

## Platforms

| Platform | Code | Status |
|---|---|---|
| Android (8.0+) | [`app/`](app) | Main app. Built APK is available in [Releases](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases) |
| Desktop (Windows, Linux, macOS) | [`desktop/`](desktop) | CLI and a small Swing window |
| iOS (16+) | [`ios/`](ios) | **Experimental.** Built IPA is available in [Releases](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases); tested on a physical iPhone |

## Downloads

The built Android and iOS applications are available in the [latest GitHub Release](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/latest):

- Android APK: [`SecureCrypt-3.0.0-core.8-android.apk`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SecureCrypt-3.0.0-core.8-android.apk)
- iOS unsigned IPA: [`SecureCrypt-3.0.0-core.8-ios-unsigned.ipa`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SecureCrypt-3.0.0-core.8-ios-unsigned.ipa)
- Checksums: [`SHA256SUMS.txt`](https://github.com/baazaouiahmed27-create/SecureCrypt-public/releases/download/v3.0.0-core.8/SHA256SUMS.txt)

The iOS package is unsigned and requires the appropriate signing and installation method for the target device.

## Features

- **Encrypt text or files** with a password, a symmetric key, or an X25519 public key.
- **SCF5 format** for new data: chunked AES-GCM with tamper, reorder and truncation detection. Legacy ENC2 / ENC3 / ENC4 files stay readable.
- **Hide data** inside text or inside PNG images, optionally protected.
- **Key management** (mobile): generate, import, export, rotate and back up keys.
- **Tools** (mobile): file hashes, password generator, image inspection, image editing.

Feature details differ by platform. See [iOS parity](docs/ios/PARITY.md) and [desktop notes](desktop/README.md).

## Build

**Android** (JDK 17+, Android SDK):

```sh
./gradlew :app:assembleDebug
```

**Desktop** (JDK 17+):

```sh
./gradlew :desktop:installDist
desktop/build/install/securecrypt/bin/securecrypt
```

**iOS:** the Swift package can be tested on a platform with Swift installed. The app has been built and tested on a physical iPhone.

**iOS core tests:**

```sh
cd ios && swift test
```

## Layout

```
app/        Android app (Kotlin, Compose)
core/       SCF5 engine shared by Android and desktop (Kotlin/JVM)
desktop/    Desktop CLI and GUI
ios/        SwiftPM package: Swift port of the core + SwiftUI app
formal/     TLA+ and Tamarin models with recorded results
tools/      Independent Python reference decryptor, verification script
docs/       Format specification, threat model, proofs, test vectors
```

## Security status

- The SCF5 design has pen-and-paper reductions, TLA+ and Tamarin models, known-answer vectors and an independent Python decryptor. These cover the design and the core, **not** the whole application.
- The app layers (UI, key storage, platform adapters) are much less verified than the core.
- The Android and iOS apps have been built and tested on physical devices. File exchange between Android and iOS has been tested successfully with no known interoperability issues.
- Steganography is **not** resistant to statistical analysis and is not a substitute for encryption.
- A lost password or key cannot be recovered.

Details: [security](docs/SECURITY.md) · [threat model](docs/THREAT_MODEL.md) · [format](docs/CRYPTO_FORMAT.md) · [proofs](docs/PROOFS.md) · [testing](docs/TESTING.md) · [changelog](docs/CHANGELOG.md)

## Reporting a vulnerability

Please do not open a public issue. Use **Security ▸ Report a vulnerability** on the GitHub repository.

## Third-party code

Argon2 and scrypt reference implementations are vendored for iOS. See [vendored dependencies](docs/ios/VENDORED.md).
