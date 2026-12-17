#!/usr/bin/env bash
# Собирает один .dmg для Apple Silicon и Intel. Запускается только на macOS.
set -euo pipefail
cd "$(dirname "$0")/../apps/desktop"
target="${CARGO_TARGET_DIR:-../../target}"
archs=(aarch64-apple-darwin x86_64-apple-darwin)
export MACOSX_DEPLOYMENT_TARGET=12.0
rustup target add "${archs[@]}"
pnpm install --frozen-lockfile
mkdir -p src-tauri/binaries
for t in "${archs[@]}"; do
  cargo build --release --locked -p arsenal-cli --target "$t"
  for b in arsenal arsenal-browser-host; do cp "$target/$t/release/$b" "src-tauri/binaries/$b-$t"; done
done
for b in arsenal arsenal-browser-host; do
  lipo -create "src-tauri/binaries/$b-aarch64-apple-darwin" "src-tauri/binaries/$b-x86_64-apple-darwin" \
    -output "src-tauri/binaries/$b-universal-apple-darwin"
done
# Ключ подписи обновлений задан (только в релизе) — добавляем артефакты автообновления (.app.tar.gz).
sign=()
[[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]] && sign=(--config src-tauri/tauri.updater.conf.json)
# Подпись «-» (ad-hoc) не заменяет сертификат Apple, но без неё macOS считает скачанную программу повреждённой.
pnpm tauri build --target universal-apple-darwin --bundles dmg,app \
  --config src-tauri/tauri.bundle.conf.json --config '{"bundle":{"macOS":{"signingIdentity":"-"}}}' "${sign[@]}" "$@"
