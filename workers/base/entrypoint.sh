#!/bin/sh
set -eu

# Enforce non-root execution inside the worker runtime boundary.
if [ "$(id -u)" -eq 0 ]; then
  echo "sentriq-worker-base: refusing to execute as UID 0 (root)" >&2
  exit 126
fi

if [ "${1:-}" = "healthcheck" ]; then
  exec /usr/local/bin/sentriq-healthcheck
fi

if [ "$#" -eq 0 ]; then
  echo "sentriq-worker-base: idle foundation entrypoint ready (non-root uid=$(id -u) gid=$(id -g))"
  exit 0
fi

# Forward signals cleanly to child process when invoked with a command.
child_pid=""
handle_term() {
  if [ -n "$child_pid" ]; then
    kill -TERM "$child_pid" 2>/dev/null || true
    wait "$child_pid" 2>/dev/null || true
  fi
  exit 143
}

trap handle_term TERM INT

"$@" &
child_pid=$!
wait "$child_pid"
