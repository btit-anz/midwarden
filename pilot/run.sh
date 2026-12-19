#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
mode="${1:-native}"
tools="$(realpath "${2:?absolute path to the pinned tools}")"
output="$(realpath -m "${3:?new absolute output directory}")"
test ! -e "$output"
mkdir -p "$output"
bash rattle/build.sh "$mode" | tee "$output/build.log"
case "$mode" in
  native) binary="$PWD/.local/midwarden" ;;
  compatibility) binary="$PWD/.local/midwarden-compat" ;;
  *) exit 2 ;;
esac
python3 -B pilot/check.py "$binary" "$output/suite"
python3 -B pilot/portability.py "$binary" | tee "$output/portability.json"
python3 -B pilot/components.py "$tools/wasmtime" "$output/component"
bash pilot/net.sh shared.py "$binary" "$tools" "$output/shared" 30
bash pilot/net.sh qualification.py "$binary" "$tools" "$output/qualification"
