#!/usr/bin/env bash
# Установщик Windows из Linux-контейнера (MinGW и NSIS). Для выпуска предпочтительна сборка MSVC в CI.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
export MSYS_NO_PATHCONV=1
mkdir -p "$root/dist"
docker run --rm -m "${MEM:-5g}" -v "$root:/src:ro" -v "$root/dist:/out" -v arsenal-cargo:/usr/local/cargo/registry \
  -v arsenal-target-windows:/target -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never arsenal-dev bash -c '
    set -e
    t=x86_64-pc-windows-gnu
    mkdir /build && cd /src
    tar c --exclude=node_modules --exclude=target --exclude=./dist --exclude=.git . | tar x -C /build
    cd /build/apps/desktop && rm -rf /target/$t/release/bundle
    pnpm install --frozen-lockfile
    cargo build --release --locked --target $t -p arsenal-cli
    mkdir -p src-tauri/binaries && cp /target/$t/release/arsenal.exe src-tauri/binaries/arsenal-$t.exe
    cp /target/$t/release/arsenal-browser-host.exe src-tauri/binaries/arsenal-browser-host-$t.exe
    pnpm tauri build --target $t --bundles nsis --config src-tauri/tauri.bundle.conf.json
    cp /target/$t/release/bundle/nsis/Arsenal*.exe /out/'
