#!/bin/bash
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
dir=${1:?pass an empty working directory}
git clone -q "${MW_BASE_REPO:-https://github.com/btit-anz/midwarden.git}" "$dir"
cd "$dir"
git checkout -q --detach fd9dfd65332802ce8527161ca4b8c12befc3c51a
cat "$here/functions.rt" >> rattle/engine/src/lib.rt
cp "$here/main.rt" rattle/cli/src/main.rt
bash rattle/build.sh native
