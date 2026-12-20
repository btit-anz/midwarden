#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# midWarden Installer | research preview, Debian 13 amd64
set -Eeuo pipefail
umask 077
die() { printf 'midWarden: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || die 'Run as an ordinary user. Only missing OS packages need sudo.'
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'Requires Linux x86-64.'
base=${MW_HOME:-"$HOME/.local/share/midwarden"}
[[ "$base" =~ ^/[a-zA-Z0-9._/-]+$ && "$base" != / ]] || die 'Use an absolute installation path without spaces.'
pilot=fd9dfd65332802ce8527161ca4b8c12befc3c51a
archive_sha=4e6c616346be482036f31990b5976694a1096040835a015fa5942d727ef4d024
candidate=edda5e933a866ae28c23205ccbfcc448035663bf4a44c170040f027613718b1c
mode=${MW_MODE:-auto}
case "$mode" in auto|foreground|service|check) ;; *) die 'Unknown MW_MODE';; esac
mkdir -p "$base"/{releases,state,cache}
[[ -O "$base" && ! -L "$base" && $(stat -c %a "$base") == 700 ]] || die 'Require a private owner-only MW_HOME (0700).'
exec 9>"$base/install.lock"
flock -n 9 || die 'Install already running.'
stage=$(mktemp -d "$base/releases/build-XXXXXXXX")
trap 'echo "Install stopped at line $LINENO. Check the output above." >&2' ERR
export PATH="$HOME/.cargo/bin:$HOME/bin:$PATH"
native=${MW_NATIVE:-}
if [[ -z "$native" && -e "$base/cache/$pilot/native" ]]; then
  (cd "$base/cache/$pilot"; sha256sum -c native.sha256)
  native="$base/cache/$pilot/native"
elif [[ -n "$native" ]]; then
  [[ -f "$native" && $(sha256sum < "$native" | cut -d' ' -f1) == "$candidate" ]] || die 'Unrecognised candidate binary.'
fi
pkgs=()
for tool in curl git openssl; do command -v "$tool" >/dev/null || pkgs+=("$tool"); done
[[ -r /etc/ssl/certs/ca-certificates.crt ]] || pkgs+=(ca-certificates)
python3 -c "import ensurepip, venv" 2>/dev/null || pkgs+=(python3 python3-venv)
python3 -c 'import ctypes; ctypes.CDLL("libseccomp.so.2")' 2>/dev/null || pkgs+=(libseccomp2)
if [[ -z "$native" ]]; then
  pkgs+=(build-essential musl-tools pkg-config libssl-dev unzip zip golang-go cmake clang file)
fi
missing=()
for p in "${pkgs[@]}"; do
  if ! dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep -q 'install ok installed'; then missing+=("$p"); fi
done
if (( ${#missing[@]} )); then
  command -v sudo >/dev/null || die "Install missing packages as administrator: ${missing[*]}"
  sudo apt-get update --error-on=any
  sudo apt-get install -y --no-install-recommends "${missing[@]}"
fi
python3 -c 'import sys; assert sys.version_info >= (3,11)'
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" && -d "$(dirname "${BASH_SOURCE[0]}")/../webadmin" ]]; then
  source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
else
  git clone -q --depth=1 --branch main https://github.com/btit-anz/midwarden.git "$stage/source"
  source_dir="$stage/source"
fi
cp -R "$source_dir/webadmin" "$stage/"
cp "$source_dir/installer/"{start.sh,requirements.txt} "$stage/"
chmod 700 "$stage/start.sh"
archive="$base/cache/$pilot.tar.gz"
if [[ ! -f "$archive" ]]; then
  curl --proto '=https' --proto-redir '=https' -fsSL --retry 3 "https://codeload.github.com/btit-anz/midwarden/tar.gz/$pilot" -o "$stage/pilot.tar.gz"
  echo "$archive_sha  $stage/pilot.tar.gz" | sha256sum -c -
  mv "$stage/pilot.tar.gz" "$archive"
fi
echo "$archive_sha  $archive" | sha256sum -c -
mkdir "$stage/engine"
tar -xzf "$archive" --strip-components=1 -C "$stage/engine"
if [[ -z "$native" ]]; then
  export RATTLE_SOURCE=${RATTLE_SOURCE:-"$base/cache/rattle"}
  pin=$(cat "$stage/engine/rattle/upstream.commit")
  if [[ ! -d "$RATTLE_SOURCE" ]]; then
    git init -q "$RATTLE_SOURCE"
    git -C "$RATTLE_SOURCE" fetch --depth=1 https://github.com/anthropics/rattle.git "$pin"
    git -C "$RATTLE_SOURCE" checkout -q --detach FETCH_HEAD
  fi
  [[ $(git -C "$RATTLE_SOURCE" rev-parse HEAD) == "$pin" ]] || die 'Rattle revision mismatch.'
  git -C "$RATTLE_SOURCE" diff --quiet HEAD -- || die 'Modified Rattle checkout.'
  if ! command -v rustup >/dev/null; then
    curl -fsSL --proto '=https' https://sh.rustup.rs -o "$stage/rustup-init.sh"
    sh "$stage/rustup-init.sh" -y --no-modify-path --profile minimal --default-toolchain none
  fi
  if ! command -v bazel >/dev/null; then
    mkdir -p "$HOME/bin"
    GOBIN="$HOME/bin" go install github.com/bazelbuild/bazelisk@v1.27.0
    ln -s bazelisk "$HOME/bin/bazel"
  fi
  (cd "$RATTLE_SOURCE/antt"; rustup target add x86_64-unknown-linux-musl)
  if [[ ! -x "$RATTLE_SOURCE/rattle/build/rattle" ]]; then
    (cd "$RATTLE_SOURCE/rattle"; ./bootstrap.sh)
  fi
  bash "$stage/engine/rattle/build.sh" native
  native="$stage/engine/.local/midwarden"
fi
install -m 700 "$native" "$stage/midwarden"
python3 -m venv "$stage/venv"
"$stage/venv/bin/pip" install --disable-pip-version-check -q --only-binary=:all: -r "$stage/requirements.txt"
"$stage/venv/bin/pip" check
python3 -B "$stage/engine/pilot/check.py" "$stage/midwarden" "$stage/suite" > "$stage/check.json"
"$stage/venv/bin/python" -IB "$stage/webadmin/verify.py" > "$stage/smoke.json"
"$stage/venv/bin/python" -B "$stage/webadmin/test_admin.py" > "$stage/admin-tests.log" 2>&1 || { tail -20 "$stage/admin-tests.log"; die "Web Admin self-test failed."; }
python3 - "$stage" "$base/state" <<'PY'
import json,sys,secrets,os
from pathlib import Path
stage,state=map(Path,sys.argv[1:])
r=json.loads((stage/'check.json').read_text())
if r['failures'] or r['vectors']!=1419 or r['malformed_rejected']!=6:
    raise SystemExit('Failed verifier acceptance')
cfg=state/'config.json'
if not cfg.exists():
    with cfg.open('x') as f:
        json.dump(dict(url="http://127.0.0.1:8787",session_key=secrets.token_urlsafe(48),
            monitor_token=secrets.token_urlsafe(32),local_token=secrets.token_urlsafe(32),
            worker_sha256=r['sha256']),f,indent=2)
if (cfg.stat().st_mode & 0o077) or cfg.is_symlink():
    raise SystemExit('Secure config.json with permissions 0600')
if json.loads(cfg.read_text())['worker_sha256']!=r['sha256']:
    raise SystemExit('Worker changed. Review its digest and configured pin before upgrading.')
print('Passed all',r['vectors'],'native vectors and 8 Web Admin checks.')
PY
(cd "$stage/webadmin"; MW_STATE="$base/state" "$stage/venv/bin/python" -B -c 'import app; assert app.ready()=={"status":"ready"}')
if [[ ! -f "$base/cache/$pilot/native" ]]; then
  mkdir -p "$base/cache/$pilot"
  install -m700 "$stage/midwarden" "$base/cache/$pilot/native"
  (cd "$base/cache/$pilot"; sha256sum native >native.sha256)
fi
if [[ "$mode" == check ]]; then
  printf 'Validated staging directory %s\n' "$stage"
  exit 0
fi
if [[ "$mode" == auto ]]; then
  if systemctl --user show-environment >/dev/null 2>&1; then mode=service; else mode=foreground; fi
fi
previous=$(readlink "$base/current" || true)
activate() {
  ln -s "$1" "$base/.new-$$"
  mv -Tf "$base/.new-$$" "$base/current"
}
if [[ "$mode" == service ]]; then
  unitdir="$HOME/.config/systemd/user"
  mkdir -p "$unitdir"
  unit="$unitdir/midwarden.service"
  if [[ -e "$unit" ]]; then
    grep -Fxq "ExecStart=$base/current/start.sh" "$unit" || die 'Different midwarden.service already installed.'
  fi
  cat > "$unit" <<EOF
[Unit]
Description=midWarden engineering preview
After=network.target
[Service]
ExecStart=$base/current/start.sh
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
UMask=0077
[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable midwarden
fi
activate "$stage"
printf 'Configuration and first login token: %s/state/config.json\n' "$base"
origin=$(python3 -c 'import sys,json;print(json.load(open(sys.argv[1]))["url"])' "$base/state/config.json")
printf 'Web Admin: %s\n' "$origin"
if [[ "$mode" == service ]]; then
  if systemctl --user restart midwarden && curl -fsS --retry 8 --retry-connrefused --retry-delay 1 -H "Host: ${origin#*://}" http://127.0.0.1:8787/readyz; then
    echo 'midWarden user service started.'
  else
    if [[ -n "$previous" ]]; then activate "$previous"; systemctl --user restart midwarden; else systemctl --user disable --now midwarden; fi
    die 'Service failed readiness.'
  fi
else
  exec 9>&-
  exec "$base/current/start.sh"
fi
