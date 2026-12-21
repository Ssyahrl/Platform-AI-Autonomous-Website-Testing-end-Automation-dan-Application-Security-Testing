#!/bin/sh
set -eu

uid="$(id -u)"
if [ "$uid" -eq 0 ]; then
  echo "unhealthy: running as root" >&2
  exit 1
fi

if [ ! -d "/work" ]; then
  echo "unhealthy: /work missing" >&2
  exit 1
fi

echo "ok uid=${uid} gid=$(id -g)"
