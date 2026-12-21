<img src="webadmin/static/mark.svg" width="86" alt="midWarden griffin">

# midWarden

**Which permissions did the agent actually use?**

A member of staff asks an assistant to show executive salaries. The payroll API refuses the request under the employee’s identity. The assistant tries a reporting tool that runs under a service account. Did the second route return the data?

A conventional integration usually follows a predefined sequence. An AI agent can choose its next tool, system or delegate while it works. Each step can use a different identity. Checking the original user’s permissions or reading a single denial leaves part of the question unanswered.

midWarden is an open-source verifier for AI agents, integrations and service accounts. It compares approved access with possible routes, observed attempts and target outcomes. A finding applies to a particular action, route and time. Missing evidence stays visible.

[Product](https://midwarden.ai/) · [Community](https://midwarden.org/) · [Agent authority example](https://midwarden.org/docs/agent-authority/) · [Installer](installer/) · [Web Admin](webadmin/) · [Native source](https://github.com/btit-anz/midwarden/tree/fd9dfd65332802ce8527161ca4b8c12befc3c51a/rattle)


## Evidence verifier update · 21 December 2026

The [0.4 source module](evidence-v4/) adds scoped withdrawal checks, separate request and delivery evidence, impact analysis and safeguards for partial feeds. It includes repeatable native policy tests. The community installer below remains the isolated engineering preview.

The [product site](https://midwarden.ai/) describes the separate internal deployment. The community tree contains no private collector configuration or production records.

## Try the engineering preview

Run as an ordinary user on a disposable Debian 13 x86-64 host with curl. Review the [bootstrap script](installer/bootstrap.sh) and [installer](installer/install.sh) first. It can use sudo to install missing packages. The initial native build needs a substantial build machine and may take a long time. Subsequent installs reuse the verified local worker.

```bash
curl -fsSL https://midwarden.org/install.sh | bash
```

Open [Web Admin](http://127.0.0.1:8787) on the host. Use the local token from the protected configuration named by the installer. Choose **Run 8 synthetic checks** and expand **Alternate login still works**. The primary route was closed, yet a second login succeeded. Marking the run reviewed preserves that result.

The preview installs the native worker, Web Admin, run history, audit log and monitoring endpoints. It runs eight fixed examples. The [full service exercise](https://github.com/btit-anz/midwarden/blob/fd9dfd65332802ce8527161ca4b8c12befc3c51a/docs/rattle-pilot.md) separately starts disposable midPoint and OpenBao instances. Keep the preview isolated from real credentials, customer records and untrusted inputs.

## Where it fits

The intended deployment sits alongside the customer’s identity governance and administration (IGA) platform. midPoint is the first integration. Other IGA adapters are planned. Approval and remediation stay with the customer’s existing systems. Applications continue to enforce their own decisions.

```mermaid
flowchart TB
  U["User or scheduled job"] --> A["Agent"]
  A -->|"User identity"| P["Payroll API"]
  A -->|"Service account"| T["Reporting tool"]
  T --> D["Payroll data"]
  P -->|"Denied read"| V["midWarden verifier"]
  D -->|"Result or evidence gap"| V
  I["midPoint or other IGA"] -->|"Owner and approved scope"| V
  C["Identity provider and vault"] -->|"Delegation and credential lifetime"| V
  V --> R["Owner reviews the finding"]
  R -.->|"Request remediation"| I
```

This payroll scenario illustrates the design. The current lab checks grant withdrawal and synthetic payment receipts. A gateway acknowledgement alone cannot establish that a ledger committed a payment.

## What runs today

```mermaid
flowchart TB
  O["Operator"] -->|"Local token or configured OIDC"| W["Web Admin"]
  W --> H["Trusted synthetic fixture host"]
  H -->|"Typed records over stdin"| N["Native Rattle verifier"]
  N -->|"Verdicts and evidence states"| H
  H --> W
  W --> S[("SQLite run and audit history")]
  W -->|"Metrics and events"| M["Monitoring tools"]
  S --> F["Optional webhook exporter"]
  F -->|"HTTPS"| X["External receiver"]
```

The verifier receives typed observations in a constrained subprocess. It has no connector credentials or remediation role. Web Admin runs outside that process. The independent exporter can forward a limited audit event without sending evidence records or authentication material from the operator session.

## Native Rattle status · 20 December 2026

The [pinned pilot revision](https://github.com/btit-anz/midwarden/tree/fd9dfd65332802ce8527161ca4b8c12befc3c51a) includes the Rattle decision functions and command-line worker. The native proof-enabled build completed using [Rattle 3237c1496bb7](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56). The installer uses that source revision. It never substitutes the Rust compatibility build.

Rattle lets us state and check properties of decision functions. For example, conflicting facts stay disputed regardless of arrival order. The build cannot establish that an external source reported a true or complete event. Rattle is an unaudited research preview.

| Engineering check | Observed result |
| --- | --- |
| Native rule suite | 1,419 cases passed, including 1,024 evidence combinations. Six malformed batches were rejected. |
| Shared service | 30 of 30 withdrawals confirmed on the original route. The control job kept working and a deliberately separate login succeeded in all 30 trials. |
| Damaged evidence | 270 inconclusive and 30 pending results from 300 altered cases. Zero false confirmations. |
| Delayed enforcement | A read succeeded 131 ms after the deadline. The later denial preserved the exception in both event orders. |
| Replay | Native and compatibility builds produced byte-identical results for 362 fresh inputs and 362 historical inputs. |
| Local recovery | The restored worker replayed 362 inputs. The journal checks rejected alteration, truncation and reordering. |

The lab operator applied the OpenBao change separately after midPoint recorded the decision. These results establish neither automated provisioning nor production readiness. See [pilot measurements and limits](docs/native-pilot.md) and the [withdrawal example](docs/withdrawal.md).

## Operations

Web Admin includes administrator and viewer roles, optional OpenID Connect sign-in, per-run evidence, JSON exports and review history. Integrations include Prometheus, structured JSON logs, an authenticated event feed and opt-in HTTPS forwarding. [Configuration and operational limits](webadmin/README.md) cover sign-in, monitoring, backup and recovery.

[Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Apache License 2.0](LICENSE)

Maintained by BTIT Consulting Limited. midWarden is an independent project.
