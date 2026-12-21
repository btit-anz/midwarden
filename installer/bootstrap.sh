#!/usr/bin/env bash
# midWarden governance service for Debian 13 amd64.
set -euo pipefail
umask 077
if (( EUID == 0 )); then echo 'Run as an ordinary user.' >&2; exit 1; fi
# The release publisher inserts the tested commit and archive checksum here.
revision=""
digest=""
if [[ -z "$revision" ]]; then
  exec bash "$(dirname "$0")/install.sh"
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "https://codeload.github.com/btit-anz/midwarden/tar.gz/$revision" -o "$work/src.tgz"
echo "$digest  $work/src.tgz" | sha256sum -c -
tar -xzf "$work/src.tgz" -C "$work" --strip-components=1
bash "$work/installer/install.sh"
