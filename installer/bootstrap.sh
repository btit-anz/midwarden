#!/usr/bin/env bash
# midWarden engineering preview. Debian 13 x86-64, synthetic lab use only.
# Source: https://github.com/btit-anz/midwarden/tree/8c711531db47c528f9354845274d9995fe341c22/installer
set -euo pipefail
umask 077
if (( EUID == 0 )); then echo 'Run as an ordinary user.' >&2; exit 1; fi
revision=8c711531db47c528f9354845274d9995fe341c22
digest=40ac11430f8443bdbbe63255d3701ab59aeb8e59a3176905ac379059b4a54908
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "https://codeload.github.com/btit-anz/midwarden/tar.gz/$revision" -o "$work/src.tgz"
echo "$digest  $work/src.tgz" | sha256sum -c -
tar -xzf "$work/src.tgz" -C "$work" --strip-components=1
bash "$work/installer/install.sh"
