#!/usr/bin/env bash
# Установщики Linux в контейнере. Папка проекта копируется внутрь, чтобы не смешивать node_modules разных систем.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
export MSYS_NO_PATHCONV=1
docker build -q -t arsenal-package -f "$root/dev/Dockerfile.package" "$root/dev"
mkdir -p "$root/dist"
docker run --rm -m "${MEM:-6g}" -v "$root:/src:ro" -v "$root/dist:/out" -v arsenal-cargo:/usr/local/cargo/registry \
  -v arsenal-target-package:/target -e CARGO_TARGET_DIR=/target -e CARGO_TERM_COLOR=never \
  -e TAURI_SIGNING_PRIVATE_KEY -e TAURI_SIGNING_PRIVATE_KEY_PASSWORD arsenal-package bash -c '
    set -e
    mkdir /build && cd /src
    tar c --exclude=node_modules --exclude=target --exclude=./dist --exclude=.git . | tar x -C /build
    rm -rf /target/release/bundle
    bash /build/dev/package.sh --bundles "${BUNDLES:-deb,rpm,appimage}"
    find /target/release/bundle -type f \( -name "Arsenal*.deb" -o -name "Arsenal*.rpm" -o -name "Arsenal*.AppImage" -o -name "Arsenal*.AppImage.sig" \) -exec cp {} /out/ \;
    cd /out && sha256sum *.deb *.rpm *.AppImage 2>/dev/null | tee SHA256SUMS'
