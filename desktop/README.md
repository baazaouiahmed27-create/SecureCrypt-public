# SecureCrypt Desktop (Windows / Linux / macOS)

Module `desktop/` = the same SCF5 core as the Android app, as a CLI plus a small Swing window.

What it does
- Encrypts to SCF5: password (Argon2id, same parameters as Android), X25519 public keys (several recipients at once), symmetric key files, optional Ed25519 sender signature.
- Decrypts SCF5 **and the Android app's legacy ENC2 / ENC3 / ENC4 files** (decrypt only; new files are always SCF5).
- Key files use the Android text format (`scpub1:` / `scprv1:` / `sckey1:`), so keys exported from the app work directly; older bare-base64 files still load. Password-locked private keys (`scprve1`) must be exported unlocked from the app.
- Nothing is written to the destination unless every chunk verified; the GUI never overwrites an existing file.

Build (JDK 17+, Internet for Gradle):
    ./gradlew :desktop:installDist          # Windows: gradlew.bat
    desktop/build/install/securecrypt/bin/securecrypt            # opens the window
    desktop/build/install/securecrypt/bin/securecrypt keygen alice
    SCF5_PASSWORD='long passphrase' securecrypt encrypt -i report.pdf -o report.scf5 --password
    securecrypt decrypt -i report.scf5 -d . -n report --key alice.key
    securecrypt decrypt -i old.enc -d . -n old --symkey team.key.txt     # legacy Android file
    ./gradlew :desktop:distZip              # portable archive
    ./gradlew :desktop:test

Commands: keygen, symkey, signkey, encrypt, decrypt, inspect (run with no arguments in a terminal for usage).

Verification status
- Verified here (Kotlin 2.0.20 compiler + JDK 21, JUnit replaced by a tiny runner, BouncyCastle replaced by stand-ins): 45 tests pass - SCF5 core (31), desktop (14). That includes the Android app's independent known-answer vectors for ENC2 (scrypt), ENC3 symmetric and ENC3 public key, tamper / truncation / wrong-key cases leaving no output file, CLI end-to-end with signing.
- NOT verified: the Gradle build itself, real BouncyCastle (Argon2id, the real SCrypt class), ENC4 password files from the Android app (needs real Argon2id), and the Swing window (compiled, never displayed).
