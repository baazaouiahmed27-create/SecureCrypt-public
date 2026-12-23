#!/usr/bin/env bash
# Started by RUN_IPHONE.bat inside WSL, from the Windows project folder.
SRC="$(pwd)"
DST="$HOME/SecureCrypt-iOS-app"
export PATH="$HOME/.local/bin:$PATH"

# Copy into the Linux filesystem (building under /mnt/c is very slow).
# Only when the Windows copy is a new delivery, so edits made in WSL are kept.
if ! cmp -s "$SRC/ios/tools/BUILD_ID" "$DST/ios/tools/BUILD_ID"; then
  if [ -d "$DST" ]; then
    BAK="$DST.bak-$(date +%Y%m%d-%H%M%S)"
    mkdir -p "$BAK" && tar -C "$DST" --exclude=.build --exclude=xtool -cf - . | tar -C "$BAK" -xf - || exit 1
    rm -rf "$DST/ios/Sources"
  fi
  mkdir -p "$DST"
  tar -C "$SRC" --exclude=.build -cf - . | tar -C "$DST" -xf - || exit 1
fi
cd "$DST/ios" || exit 1
command -v code >/dev/null && code .

if ! command -v swift >/dev/null; then
  echo "Swift is not installed in this WSL. Install it (https://www.swift.org/install/linux/), then run the .bat again."
  exit 1
fi
if ! command -v xtool >/dev/null; then
  echo "Installing xtool..."
  mkdir -p "$HOME/.local/bin"
  curl -fL "https://github.com/xtool-org/xtool/releases/latest/download/xtool-$(uname -m).AppImage" -o "$HOME/.local/bin/xtool" || exit 1
  chmod +x "$HOME/.local/bin/xtool"
fi
if ! swift sdk list 2>/dev/null | grep -q darwin; then
  echo "First-time setup: you need Xcode.xip (downloaded from developer.apple.com) and your Apple ID."
  xtool setup || exit 1
fi

script -qec "xtool dev" "$DST/build.log"
RC=$?
cp "$DST/build.log" "$SRC/BUILD_LOG.txt" 2>/dev/null
if [ $RC -eq 0 ]; then echo "DONE. Open SecureCrypt on the iPhone."
else echo "FAILED. See BUILD_LOG.txt next to the .bat for details."; fi
exit $RC
