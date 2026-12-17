#!/usr/bin/env bash
# Выполняет команду в Linux-контейнере: dev/run.sh cargo test -p arsenal-core
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
export MSYS_NO_PATHCONV=1
exec docker run --rm -m "${MEM:-5g}" -v "$root:/work" -v arsenal-cargo:/usr/local/cargo/registry \
  -v "${TARGET_VOLUME:-arsenal-target}:/target" -e CARGO_TARGET_DIR=/target -w /work ${DOCKER_ARGS:-} \
  "${IMAGE:-arsenal-dev}" "$@"
