#!/usr/bin/env bash
# Проверяет готовый .dmg на macOS: образ, подпись, архитектуры, CLI и запуск окна. Снимок экрана кладёт в $2.
set -euo pipefail
dmg="$1"; shots="$2"; mkdir -p "$shots"
mnt="$(mktemp -d)"; apps="$(mktemp -d)"
hdiutil attach "$dmg" -nobrowse -readonly -mountpoint "$mnt"
cp -R "$mnt/Arsenal.app" "$apps/"
hdiutil detach "$mnt"
app="$apps/Arsenal.app"
codesign --verify --deep --strict --verbose=2 "$app"
for b in arsenal-desktop arsenal arsenal-browser-host; do
  echo "$b: $(lipo -archs "$app/Contents/MacOS/$b")"
  lipo "$app/Contents/MacOS/$b" -verify_arch arm64 x86_64
done
"$app/Contents/MacOS/arsenal" --version
"$app/Contents/MacOS/arsenal-desktop" > "$shots/app.log" 2>&1 &
pid=$!
sleep 15
screencapture -x "$shots/window.png" || echo "снимок экрана недоступен"
if ! kill -0 "$pid"; then echo "программа закрылась сама:"; cat "$shots/app.log"; exit 1; fi
kill "$pid"
echo "программа запустилась и работала 15 секунд"
