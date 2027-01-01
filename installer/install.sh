#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -Eeuo pipefail
umask 077
die() { printf 'midWarden: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 ]] || die 'Use an ordinary account. Install missing OS packages with sudo.'
[[ $(uname -sm) == 'Linux x86_64' ]] || die 'Requires Linux x86-64.'
source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
base=${MW_HOME:-"$HOME/.local/share/midwarden"}
mode=${MW_MODE:-auto}
case "$mode" in auto|foreground|service|check) ;; *) die 'Unknown MW_MODE';; esac
[[ "$base" =~ ^/[a-zA-Z0-9._/-]+$ && "$base" != / && "$base" != *..* ]] || die 'Use a private absolute path without spaces.'
mkdir -p "$base"/{releases,state,backups}
for d in "$base" "$base"/{releases,state,backups}; do
  [[ -O "$d" && ! -L "$d" && $(stat -c %a "$d") == 700 ]] || die "Unsafe directory $d, expected mode 0700"
done
exec 9>"$base/install.lock"
flock -n 9 || die 'Another installation is running.'
stage=$(mktemp -d "$base/releases/release-XXXXXXXX")
trap 'echo "Installation stopped at line $LINENO. Check the output above." >&2' ERR
if ! python3 -c 'import venv,ensurepip,sqlite3,ssl,sys;assert sys.version_info>=(3,11)' 2>/dev/null || ! command -v openssl >/dev/null; then
 command -v sudo >/dev/null || die 'Install python3 python3-venv ca-certificates and openssl'
 sudo apt-get update --error-on=any
 sudo apt-get install -y --no-install-recommends python3 python3-venv ca-certificates openssl
fi
python3 -c 'import sys;assert sys.version_info[:2]==(3,13)' || die 'Install CPython 3.13 on Debian 13 amd64'
cp "$source_dir/installer/native/NOTICE" "$stage/NOTICE"
cp -R "$source_dir"/{webadmin,evidence-v4,product,docs} "$stage/"
cp "$source_dir/installer/"{start.sh,requirements.txt,mwctl} "$stage/"
chmod 700 "$stage/"{start.sh,mwctl}
candidate=49c05846e73d0e7c33da6a96cfd50d99384359be76d528799593dcf149b50327
archive="$source_dir/installer/native/midwarden-linux-amd64.gz"
echo 'b70bcfe281084f32ed895587b5821f11fd7176b2e89043e68b19f401a243690a  '"$archive" | sha256sum -c -
gzip -dc "$archive" > "$stage/midwarden"
echo "$candidate  $stage/midwarden" | sha256sum -c -
chmod 700 "$stage/midwarden"
python3 -m venv "$stage/venv"
py="$stage/venv/bin/python"
"$py" -m pip install --disable-pip-version-check -q --require-hashes --only-binary=:all: -r "$stage/requirements.txt"
"$py" -m pip check
(cd "$stage/evidence-v4"; mkdir -p .bin; ln -s ../../midwarden .bin/mw-native; "$py" -B -m unittest test_policy test_interop)
(cd "$stage/webadmin"; "$py" -B -m unittest -v test_admin test_governance test_source_floor) >"$stage/verification.log" 2>&1 || { tail -24 "$stage/verification.log"; die 'Acceptance failed'; }
(cd "$stage/product" && PYTHONPATH="$stage/evidence-v4" "$py" -B -m unittest test_owner_inventory) || die "Owner inventory acceptance failed"
(cd "$stage/product" && PYTHONPATH="$stage/evidence-v4" "$py" -B -m unittest test_descriptive_module) || die "Target evidence acceptance failed"
(cd "$stage/product" && PYTHONPATH="$stage/evidence-v4" "$py" -B -m unittest test_withdrawal_replay) || die "Withdrawal replay acceptance failed"
(cd "$stage/product" && PYTHONPATH="$stage/evidence-v4" "$py" -B -m unittest test_evidence_contract test_fix_c420d800cb3e) || die "Evidence contract acceptance failed"
(cd "$stage/webadmin" && "$py" -B -m unittest test_receipt_report) || die "Receipt report acceptance failed"
(cd "$stage/webadmin" && "$py" -B -m unittest test_scope_drift) || die "Scope drift acceptance failed"
if [[ "$mode" == check ]]; then echo "Validated $stage"; exit 0; fi
if [[ "$mode" == auto ]]; then
  if systemctl --user show-environment >/dev/null 2>&1; then mode=service; else mode=foreground; fi
fi
previous=$(readlink "$base/current" || true)
if [[ "$mode" == service ]]; then
  systemctl --user show-environment >/dev/null || die 'No systemd user manager'
  unitdir="$HOME/.config/systemd/user"
  mkdir -p "$unitdir"
  unit="$unitdir/midwarden.service"
  if [[ -e "$unit" ]]; then
    grep -Fxq "ExecStart=$base/current/start.sh" "$unit" || die 'Another midwarden.service is installed.'
  fi
  if [[ -e "$unitdir/midwarden-check.service" ]]; then
    grep -Fxq "ExecStart=$base/current/mwctl maintenance" "$unitdir/midwarden-check.service" || die 'Another maintenance service is installed.'
  elif [[ -e "$unitdir/midwarden-check.timer" ]]; then die 'Another maintenance timer is installed.'
  fi
  cat > "$unit" <<EOF
[Unit]
Description=midWarden workload governance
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
  cat > "$unitdir/midwarden-check.service" <<EOF
[Unit]
Description=midWarden source and review maintenance
After=midwarden.service
[Service]
Type=oneshot
UMask=0077
ExecStart=$base/current/mwctl maintenance
NoNewPrivileges=yes
EOF
  cat > "$unitdir/midwarden-check.timer" <<EOF
[Unit]
Description=Refresh midWarden checks
[Timer]
OnActiveSec=2min
OnUnitActiveSec=5min
[Install]
WantedBy=timers.target
EOF
  systemctl --user daemon-reload
fi
backup=$(mktemp -d "$base/backups/upgrade-XXXXXXXX")
MW_STATE="$base/state" "$py" -B "$stage/product/setup.py" "$candidate" "$backup"
activate() {
  ln -s "$1" "$base/.new-$$"
  mv -Tf "$base/.new-$$" "$base/current"
}
rollback() {
  trap - ERR
  if [[ -f "$backup/config.json" ]]; then cp "$backup/config.json" "$base/state/config.json"; fi
  if [[ -n "$previous" ]]; then activate "$previous"; else rm -f "$base/current"; fi
  if [[ "$mode" == service && -n "$previous" ]]; then systemctl --user restart midwarden; fi
  die "Startup failed. Previous configuration retained in $backup"
}
trap rollback ERR
(cd "$stage/webadmin"; MW_STATE="$base/state" "$py" -B -c 'import app; assert app.ready()=={"status":"ready"}; c=app.app.test_client(); assert c.get("/healthz",base_url=app.base).status_code==200')
activate "$stage"
origin=$("$py" -c 'import sys,json;print(json.load(open(sys.argv[1]))["url"])' "$base/state/config.json")
port=$("$py" -c 'import sys,json;print(json.load(open(sys.argv[1]))["port"])' "$base/state/config.json")
echo "Web Admin $origin"
echo "Protected settings $base/state/config.json and governance.json"
echo "Command line $base/current/mwctl"
if [[ "$mode" == service ]]; then
  systemctl --user restart midwarden
  ready=0
  for attempt in {1..12}; do
    if systemctl --user is-active --quiet midwarden && curl --max-time 2 -fs -H "Host: ${origin#*://}" "http://127.0.0.1:$port/readyz"; then ready=1; break; fi
    sleep 1
  done
  [[ "$ready" = 1 ]] || rollback
  systemctl --user enable midwarden
  systemctl --user enable --now midwarden-check.timer
else
  exec 9>&-
  exec "$base/current/start.sh"
fi
