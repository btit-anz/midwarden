#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.cargo/bin:$HOME/bin:$PATH"
source_tree=$(realpath "${RATTLE_SOURCE:-$HOME/rattle}")
test "$(git -C "$source_tree" rev-parse HEAD)" = "$(cat upstream.commit)"
base=$(pwd)
output="$base/../.local"
mkdir -p "$output"
case "${1:-native}" in
  native)
    test -x "$source_tree/rattle/build/rattle"
    if [[ -e upstream ]]; then test "$(realpath upstream)" = "$source_tree"
    else ln -s "$source_tree" upstream; fi
    (cd "$source_tree/rattle" && cmp build/stage4/rattle build/stage5/rattle &&
       cmp build/stage5/rattle build/rattle)
    bazel build --jobs=4 //engine:warden //cli:midwarden
    install -m 700 bazel-bin/cli/midwarden "$output/midwarden"
    sha256sum "$source_tree/rattle/build/rattle" "$output/midwarden"
    ;;
  compatibility)
    # Rust is an independent executable check of the same function bodies.
    # rustc does not read AnTT clauses. This path cannot produce a native verdict.
    tmp=$(mktemp -d)
    trap 'rm -rf -- "$tmp"' EXIT
    sed -e '/^#\[total\]/d' -e '/^    ensures {/d' engine/src/lib.rt > "$tmp/lib.rs"
    sed '/^#!\[dialect(Rust)\]/d' cli/src/main.rt > "$tmp/main.rs"
    cd "$source_tree/antt"
    rustc --version
    rustc -Dwarnings --edition=2021 --crate-name warden --crate-type lib "$tmp/lib.rs" -o "$tmp/libwarden.rlib"
    rustc -Dwarnings --edition=2021 "$tmp/main.rs" --extern warden="$tmp/libwarden.rlib" -o "$output/midwarden-compat"
    sha256sum "$output/midwarden-compat"
    ;;
  *) echo 'Expected native or compatibility' >&2; exit 2 ;;
esac
