# Install and operate midWarden

Use a dedicated, ordinary account on Debian 13 amd64 with Bash, curl, gzip, tar, util-linux, Python 3.13, venv, OpenSSL and trusted CA certificates. Allow outbound HTTPS to GitHub and PyPI. The installer can ask sudo to install missing Python and OpenSSL packages. It refuses to run as root.

```bash
curl -fsSL https://midwarden.org/install.sh | bash
```

To inspect the script first, download it with curl and read it before running it with Bash. The published script pins the GitHub commit and checks the archive SHA-256. From an independently reviewed checkout, run `bash installer/install.sh`. Both paths install the same application. Hashes protect the pinned inputs. Distribution still depends on the trusted release site and GitHub. There is no independent release signature.

## First sign-in

1. Open [Web Admin](http://127.0.0.1:8787/) on the host. For a remote server, tunnel the same loopback port over SSH.
2. In a private terminal, read only the `local_token` field of `~/.local/share/midwarden/state/config.json`. Use it on the sign-in page. Keep it out of chat, logs and shell history.
3. Review the host source. It groups processes by executable under the service account and leaves out arguments and environment variables. A partial source cannot authorise a call.
4. Follow the [operator guide](../docs/operations.md) to configure external sources and target access. The installer creates unique local credentials. It cannot create accounts in your directory or infer who may approve access.

## Service and upgrades

Choose an installation directory on a filesystem that permits execution. A noexec mount prevents the Rattle worker from starting. See the [release verification report](../docs/verification-0.6.md).

The default location is `~/.local/share/midwarden`. Set `MW_HOME` to a private absolute path without spaces and `MW_PORT` to a free port before the first run. The installer retains the configured port on upgrade. It verifies both native digests, installs hash-pinned wheels and runs the policy and web tests in an isolated release before switching the current symlink. A previous installation keeps its configuration and database. Old demonstration runs stay outside the operational inventory.

With a systemd user manager, the installer starts a user service and a five-minute maintenance timer. Check `systemctl --user status midwarden midwarden-check.timer` and `journalctl --user -u midwarden -u midwarden-check`. Arrange for a persistent user manager if the host must run after logout. Without one, Bash stays in the foreground. Use a supervisor for `current/start.sh` and schedule `current/mwctl maintenance` every five minutes. A nonzero maintenance status requires investigation. Expired grants also fail at decision time.

Set `MW_MODE` to `service`, `foreground` or `check` to override automatic selection. The check mode stages and tests a release without activating it. Stop the old foreground process before upgrading. Preserve the old release and the backup until verification succeeds. For a previously customised or commercial deployment, test migration on a separate host first.

## Backup and recovery

```bash
cd ~/.local/share/midwarden
umask 077
current/mwctl backup "$PWD/backups/manual-$(date +%s)"
current/mwctl api integrity
```

The backup uses the SQLite backup API, checks the database and audit chain, clears web sessions from the copy and saves both configuration files. Protect and encrypt the backup. It contains secrets. Back up referenced keys, trust files and the matching release separately.

To recover, stop the service and timer and keep outbound access blocked. Preserve the existing state directory. Copy the three backup files into a new private state directory using mode 0600. Restore the matching release and referenced files. Set mode to observe in governance.json before starting. Run the integrity and summary commands and sign in. Reconcile revocations, outstanding requests and source updates since the backup. Rotate restored credentials before reconnecting targets. Never replay an uncertain call. A local hash chain cannot detect a complete rollback without an independent copy of the last trusted hash.

On removal, stop and disable the service and timer, remove their user unit files and reload systemd. Revoke issued credentials and preserve required audit records before deleting any state.
