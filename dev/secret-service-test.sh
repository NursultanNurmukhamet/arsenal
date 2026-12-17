#!/usr/bin/env bash
# Быстрая разблокировка и сигналы блокировки экрана с настоящими D-Bus и gnome-keyring.
export ARSENAL_SECRET_SERVICE=1
exec dbus-run-session -- bash -c '
  echo -n test | gnome-keyring-daemon --unlock --components=secrets >/dev/null
  sleep 1
  cargo test -p arsenal-platform'
