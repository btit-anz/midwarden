# midWarden Installer

This installer runs eight fixed examples in Web Admin with a pinned Rattle worker. To check your own records, use the [current source](../evidence-v4/) instead. Start on a disposable Debian 13 amd64 machine with an ordinary account, Bash, curl, outbound HTTPS and sudo for missing OS packages. For the first source build, allow a substantial amount of time, RAM and free disk. The lab used a 40 GiB VM with 12 logical CPUs and a 100 GB disk. These are test conditions, not minimum requirements.

```bash
curl -fsSL https://midwarden.org/install.sh | bash
```

From a reviewed checkout, run `bash installer/install.sh` from its root. The [network command](https://midwarden.org/install.sh) checks the archive digest for [preview 8c71153](https://github.com/btit-anz/midwarden/tree/8c711531db47c528f9354845274d9995fe341c22). To repeat the same build later, record the commit you used. There is no signed public binary distribution.

## What happens

1. Check architecture, account and required software. Request OS packages through apt where necessary. The installer refuses to run as root.
2. Fetch the pinned pilot archive and compare its SHA-256. Fetch the exact upstream Rattle commit. Bootstrap Rust and Bazelisk if absent, build the compiler when needed and use the pilot’s native build checks.
3. Create a private Python environment. Run 1,419 decision cases, reject malformed batches, compare the eight dashboard verdicts and test the admin and identity flows before activation.
4. Keep protected credentials and SQLite history under `~/.local/share/midwarden/state`. Cache the worker by pilot revision. Activate a release via the `current` symlink. Install a systemd user service when available, otherwise run in the foreground.
5. Open [Web Admin](http://127.0.0.1:8787) locally. For a remote lab use an SSH tunnel ending at that host’s loopback port 8787. Read only the `local_token` field of `state/config.json` in a private terminal. Keep it out of logs, issues and shell history.

The preview uses trusted synthetic fixtures. It does not enrol a tenant, create a database server, configure corporate SSO, change firewall rules or deploy the separate disposable midPoint and OpenBao lab.

## Options

| Variable | Effect |
| --- | --- |
| `MW_HOME` | Absolute, private installation directory, mode 0700. No spaces. |
| `MW_MODE` | `auto`, `foreground`, `service` or `check`. Check mode prepares and tests a release without activating it. |
| `RATTLE_SOURCE` | Existing clean checkout at the pinned compiler revision. Otherwise the installer bootstraps in its private cache. |
| `MW_NATIVE` | Optional absolute path to an existing lab candidate. Accepted only when its hash matches the recorded worker. No private binary is downloaded. |

Rerun the command to upgrade. The installer checks the cached binary and preserves state. A worker digest change requires an operator review before updating the pin in the configuration. The user service runs in the context of the installing account and follows its login lifecycle. Use a dedicated lab account. To run independently of a login, arrange user service persistence through the host administrator.

## Stop, recover and remove

For a user service use `systemctl --user status midwarden`, `journalctl --user -u midwarden` and `systemctl --user stop midwarden`. In foreground mode use Ctrl+C. Stop the service before taking a protected copy of the state directory. Record `readlink ~/.local/share/midwarden/current` before upgrading. To roll back, stop the service, restore a compatible state backup, repoint the current symlink to the recorded release and start the service. Never combine old credentials with a state copy you do not trust.

To uninstall, disable the user unit with `systemctl --user disable --now midwarden`, remove the corresponding user unit file and reload the user manager. Archive required state securely before removing the private installation directory. OS packages and shared language toolchains remain installed.

See [Web Admin operations](../webadmin/) for SSO, role mapping, log forwarding and the monitoring API.
