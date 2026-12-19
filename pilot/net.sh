#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
test "$(id -u)" != 0
umask 077
ulimit -c 0
export PYTHONDONTWRITEBYTECODE=1
exec unshare -Urnu -- /bin/bash -ec 'hostname localhost; ip link set lo up; exec python3 -B "$@"' mw "$@"
