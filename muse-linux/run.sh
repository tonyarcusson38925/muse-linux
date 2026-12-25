#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -f "${SCRIPT_DIR}/native/libmuse_noise.so" || ! -f "${SCRIPT_DIR}/native/libmuse_opus.so" ]]; then
    make -C "${SCRIPT_DIR}/native"
fi

export PYTHONPATH="${SCRIPT_DIR}${PYTHONPATH:+:${PYTHONPATH}}"
exec python3 -m muse_linux "$@"
