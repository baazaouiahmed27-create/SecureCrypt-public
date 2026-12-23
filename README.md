# SecureCrypt

**English** | [العربية](README.ar.md)

Offline file and text encryption with steganography, for Android, desktop and iOS.

> [!WARNING]
> SecureCrypt has **not had an independent security audit**. Do not rely on it to protect high-risk data. Read [Security status](#security-status) first.

## Platforms

| Platform | Code | Status |
|---|---|---|
| Android (8.0+) | [`app/`](app) | Main app. Build it yourself; no APK is published |
| Desktop (Windows, Linux, macOS) | [`desktop/`](desktop) | CLI and a small Swing window |
| iOS (16+) | [`ios/`](ios) | **Experimental.** SwiftUI port, not yet verified on a device |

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

**iOS from Windows** (WSL Ubuntu 24.04, Swift, `usbipd-win`, an Apple ID and `Xcode.xip`): connect the iPhone and run `RUN_IPHONE.bat`. It uses [xtool](https://github.com/xtool-org/xtool) and stops some Apple services on Windows while it runs; `RUN_IPHONE.bat restore` gives the iPhone back. Read the script before running it.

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
- The iOS app layer has no recorded successful test. Earlier iOS core tests ran on Linux with a different `swift-crypto` version than the one now pinned.
- Steganography is **not** resistant to statistical analysis and is not a substitute for encryption.
- A lost password or key cannot be recovered.

Details: [security](docs/SECURITY.md) · [threat model](docs/THREAT_MODEL.md) · [format](docs/CRYPTO_FORMAT.md) · [proofs](docs/PROOFS.md) · [testing](docs/TESTING.md) · [changelog](docs/CHANGELOG.md)

## Reporting a vulnerability

Please do not open a public issue. Use **Security ▸ Report a vulnerability** on the GitHub repository.

## Third-party code

Argon2 and scrypt reference implementations are vendored for iOS. See [vendored dependencies](docs/ios/VENDORED.md).
