#!/usr/bin/env bash
# Reproduce every machine check. Needs: JDK 17+, Python 3 + `cryptography`, tla2tools.jar, tamarin-prover 1.10 + maude.
set -e
./gradlew :core:test                                                      # JVM tests (needs network for Gradle/Maven)
python3 tools/scf5_ref.py docs/test-vectors/scf5-v1.txt                   # independent implementation
for c in ok nofin noidx; do                                               # nofin/noidx MUST report a violation
  java -cp tla2tools.jar tlc2.TLC -config formal/SCF5Stream_$c.cfg -deadlock formal/SCF5Stream.tla | grep -E "completed|violated"
done
LANG=C.UTF-8 tamarin-prover --derivcheck-timeout=0 --prove formal/scf5.spthy | sed -n '/summary of summaries/,$p'
