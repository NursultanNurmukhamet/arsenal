#!/usr/bin/env bash
# Собирает установщик для текущей системы: интерфейс, CLI, окно. Результат в $CARGO_TARGET_DIR/release/bundle.
set -euo pipefail
cd "$(dirname "$0")/../apps/desktop"
triple="$(rustc -vV | sed -n 's/^host: //p')"
ext=""; [[ "$triple" == *windows* ]] && ext=".exe"
target="${CARGO_TARGET_DIR:-../../target}"
pnpm install --frozen-lockfile
cargo build --release --locked -p arsenal-cli
mkdir -p src-tauri/binaries
cp "$target/release/arsenal$ext" "src-tauri/binaries/arsenal-$triple$ext"
cp "$target/release/arsenal-browser-host$ext" "src-tauri/binaries/arsenal-browser-host-$triple$ext"
# Ключ подписи обновлений задан (только в релизе) — собираем подписанные артефакты автообновления.
sign=()
[[ -n "${TAURI_SIGNING_PRIVATE_KEY:-}" ]] && sign=(--config src-tauri/tauri.updater.conf.json)
pnpm tauri build --config src-tauri/tauri.bundle.conf.json "${sign[@]}" "$@"
