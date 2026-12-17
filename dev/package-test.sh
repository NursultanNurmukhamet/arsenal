#!/usr/bin/env bash
# Ставит готовые пакеты из dist в чистые системы, запускает окно и проверяет, что команда arsenal его видит.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && (pwd -W 2>/dev/null || pwd))"
export MSYS_NO_PATHCONV=1
check='
export DISPLAY=:9 LIBGL_ALWAYS_SOFTWARE=1 WEBKIT_DISABLE_DMABUF_RENDERER=1
Xvfb :9 -screen 0 1400x900x24 >/dev/null 2>&1 & sleep 2
command -v arsenal arsenal-desktop
dbus-run-session -- bash -c "arsenal-desktop >/tmp/log 2>&1 & sleep 12; arsenal status; code=\$?; pgrep -f WebKitWebProcess >/dev/null && echo окно: есть || { cat /tmp/log; exit 1; }; exit \$code"'
for image in debian:13 ubuntu:22.04 ubuntu:24.04; do
  echo "== $image"
  docker run --rm --shm-size=512m -v "$root/dist:/dist:ro" "$image" bash -c "set -e
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq; apt-get install -y -qq /dist/Arsenal_*_amd64.deb xvfb dbus-x11 procps >/dev/null 2>&1
    $check"
done
echo "== fedora"
docker run --rm --shm-size=512m -v "$root/dist:/dist:ro" fedora:latest bash -c "set -e
    dnf install -y -q /dist/Arsenal-*.x86_64.rpm xorg-x11-server-Xvfb dbus-daemon procps-ng which >/dev/null 2>&1
    $check"
