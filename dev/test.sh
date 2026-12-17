#!/usr/bin/env bash
# Все тесты Rust в одноразовом контейнере, включая сценарии с настоящим sshd.
cd "$(dirname "$0")/.."
DOCKER_ARGS="-e ARSENAL_CONTAINER=1" exec dev/run.sh cargo test "$@"
