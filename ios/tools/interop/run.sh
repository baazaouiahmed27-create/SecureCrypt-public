#!/usr/bin/env bash
# Kotlin <-> Swift legacy/key interop. Needs kotlinc, JDK, BouncyCastle jar (BC=path). Run from repo root.
set -e
: "${KOTLINC:=kotlinc}" "${BC:=/usr/share/java/bcprov.jar}"
A=app/src/main/java/com/securecrypt/app; I=ios/tools/interop; T=$(mktemp -d)
$KOTLINC -cp "$BC" core/src/main/kotlin $A/Crypto.kt $A/KeyCodec.kt $A/KeyBackup.kt $A/Scf5Bridge.kt $I/Stub.kt $I/Interop.kt -include-runtime -d $T/i.jar
java -cp "$T/i.jar:$BC" InteropKt make $T/kotlin.txt
(cd ios && INTEROP_IN=$T/kotlin.txt INTEROP_OUT=$T/swift.txt ${SWIFT_TEST:-swift test --filter InteropTests})
java -cp "$T/i.jar:$BC" InteropKt check $T/swift.txt
