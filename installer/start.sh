#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -eu
umask 077
release=$(dirname "$(realpath "$0")")
export MW_STATE=$(realpath "$release/../../state")
cd "$release/webadmin"
exec "$release/venv/bin/gunicorn" --no-control-socket --bind 127.0.0.1:8787 --workers 2 --worker-class sync --timeout 45 --preload app:app
