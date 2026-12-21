<img src="webadmin/static/mark.svg" width="86" alt="midWarden griffin">

# midWarden

**Review access for AI agents and service accounts.**

An administrator closes a ticket to remove an agent’s access. The first login stops working. A second login still opens the same report. Which account worked, when did it last succeed and who should follow up?

midWarden checks the records you give it. It flags missing owners, overdue reviews and evidence that access continued after a deadline. A reviewer can then ask the system owner to investigate. The application remains responsible for enforcing access.

[What works and what is planned](docs/coverage.md) · [Product](https://midwarden.ai/) · [Community](https://midwarden.org/) · [Worked example](https://midwarden.org/docs/agent-authority/)

## Where to start

| I want to | Start here |
| --- | --- |
| See a second account succeed after the first one fails | [Install Web Admin](installer/) and run the eight fixed examples |
| Check my directory or compare an AuthZEN decision with an application result | [Build the current worker](evidence-v4/) and run the command-line checks |
| See which rules run in Rattle | [Decision functions](evidence-v4/native/functions.rt) and [test coverage](docs/coverage.md) |
| Repeat the withdrawal experiment | [Read the lab results](docs/native-pilot.md) and [follow the timeline](docs/withdrawal.md) |

BTIT runs a separate internal service that reads live records from midPoint and other systems. The public installer runs an earlier lab version. It cannot connect you to the BTIT service.

## Try the engineering preview

Run as an ordinary user on a disposable Debian 13 x86-64 host with curl. Review the [bootstrap script](installer/bootstrap.sh) and [installer](installer/install.sh) first. It can use sudo to install missing packages. The first build can take a long time. Later installs reuse the local worker after checking its fingerprint.

```bash
curl -fsSL https://midwarden.org/install.sh | bash
```

Open [Web Admin](http://127.0.0.1:8787) on the host. Use the local token from the protected configuration named by the installer. Choose **Run 8 synthetic checks** and expand **Alternate login still works**. The primary route was closed, yet a second login succeeded. Marking the run reviewed preserves that result.

The preview installs the native worker, Web Admin, run history, audit log and monitoring endpoints. It runs eight fixed examples. The [full service exercise](https://github.com/btit-anz/midwarden/blob/fd9dfd65332802ce8527161ca4b8c12befc3c51a/docs/rattle-pilot.md) separately starts disposable midPoint and OpenBao instances. Keep the preview isolated from real credentials, customer records and untrusted inputs.

## Where it fits

The diagram shows a possible payroll review. An identity governance and administration (IGA) system records approved access. A reviewer compares that approval with the application logs.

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

## How the Web Admin preview works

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

The [pinned pilot revision](https://github.com/btit-anz/midwarden/tree/fd9dfd65332802ce8527161ca4b8c12befc3c51a) includes the Rattle decision functions and command-line worker. The native proof-enabled build completed using [Rattle 3237c1496bb7](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56). The preview installer uses that source revision. It never substitutes the Rust compatibility build.

Rattle lets us state and check properties of decision functions. For example, conflicting facts stay disputed regardless of arrival order. The build cannot establish that an external source reported a true or complete event. Rattle is an unaudited research preview.

| Engineering check | Observed result |
| --- | --- |
| Native rule suite | 1,419 cases passed, including 1,024 evidence combinations. Six malformed batches were rejected. |
| Shared service | 30 of 30 withdrawals confirmed on the original route. The control job kept working and a deliberately separate login succeeded in all 30 trials. |
| Damaged evidence | 270 inconclusive and 30 pending results from 300 altered cases. Zero false confirmations. |
| Delayed enforcement | A read succeeded 131 ms after the deadline. The later denial preserved the exception in both event orders. |
| Replay | Native and compatibility builds produced byte-identical results for 362 fresh inputs and 362 historical inputs. |
| Local recovery | The restored worker replayed 362 inputs. The journal checks rejected alteration, truncation and reordering. |

The lab operator applied the OpenBao change separately after midPoint recorded the decision. Automated provisioning and production readiness remain unverified. See [pilot measurements and limits](docs/native-pilot.md) and the [withdrawal example](docs/withdrawal.md).

## Operations

Web Admin includes administrator and viewer roles, optional OpenID Connect sign-in, per-run evidence, JSON exports and review history. Integrations include Prometheus, structured JSON logs, an authenticated event feed and opt-in HTTPS forwarding. [Configuration and operational limits](webadmin/README.md) cover sign-in, monitoring, backup and recovery.

[Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [Apache License 2.0](LICENSE)

Maintained by BTIT Consulting Limited. midWarden is an independent project.
