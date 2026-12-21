<img src="webadmin/static/mark.svg" width="86" alt="midWarden griffin">

# midWarden

**Control what an AI agent can do with a service account.**

An assistant loses access to a report through one login. Its payroll tool still has another account. midWarden helps you find those paths, decide which calls to allow and check what the application accepted.

## Install on Debian 13 amd64

Run this command as an ordinary user.

```bash
curl -fsSL https://midwarden.org/install.sh | bash
```

Open [Web Admin](http://127.0.0.1:8787/) on the same machine. Use the local sign-in token in the protected configuration described in the [installation guide](installer/). The initial inventory covers programs running under the installation account. It cannot see your entire organisation. You can inspect the first report without printing any credentials.

```bash
cd ~/.local/share/midwarden/current
./mwctl api summary
./mwctl api issues
./mwctl api integrity
```

## What ships in 0.6

| Task | What you can do |
| --- | --- |
| Investigate a workload | Trace known paths, simulate removing a link and see whether other routes remain. Assign the finding and record the ticket. |
| Control a tool call | Bind a grant to a specific identity, tool definition, action, arguments, purpose and recipient. Require an independent review and a short-lived credential. |
| Check a change | Revoke the grant, check outstanding calls and optionally disable a named directory account. Record what happened at the application separately. |
| Operate the service | Use Web Admin, SSO, the command line, an HTTP API or eight read-only MCP tools. Collect metrics and audit events. |

The gateway starts in observation mode. You choose the authoritative inventory, connect a target, certify a grant and enable the route before it can call a tool. Agents that can reach an application directly may still have another way in.

```mermaid
flowchart TD
  D["Directory and inventory"] --> S["Evidence and grants"]
  O["Owner and reviewer"] --> S
  S --> R["Native Rattle decisions"]
  A["Agent"] --> G["MCP gateway"]
  G --> R
  R -->|Approved call| T["Configured tool"]
  T -->|Result| V["Recheck before release"]
  V --> L["Audit and review"]
  R -->|Refused call| L
```

[Native Rattle source](evidence-v4/native/) implements access-path traversal and the central decision rules. Python handles protocols, storage, evidence preparation, reports and the user interfaces. The worker must pass its hash check and run successfully for a decision to proceed.

## Guides

[Release checks, test results and SHA-256 digests](docs/verification-0.6.md)

- [Install, upgrade and restore](installer/) and [configure Web Admin and SSO](webadmin/)
- [Connect sources, configure a route and govern the first call](docs/operations.md)
- [OpenAPI](docs/openapi.json), [AsyncAPI](docs/asyncapi.json) and [standards coverage](docs/coverage.md)
- [Build the Rattle worker](evidence-v4/) and [review the earlier withdrawal experiment](docs/withdrawal.md)
- [Product](https://midwarden.ai/) and [community](https://midwarden.org/)

This is a single-node distribution. The isolated integration tests used BTIT infrastructure. A production rollout needs its own access review, recovery drill and target checks. See [security reporting](SECURITY.md).
