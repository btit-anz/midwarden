#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -eu
umask 077
release=$(dirname "$(realpath "$0")")
export MW_STATE=$(realpath "$release/../../state")
cd "$release/webadmin"
port=$("$release/venv/bin/python" -c 'import os,json;print(int(json.load(open(os.environ["MW_STATE"]+"/config.json"))["port"]))')
exec "$release/venv/bin/gunicorn" --no-control-socket --bind 127.0.0.1:$port --workers 2 --worker-class sync --timeout 45 --preload app:app
