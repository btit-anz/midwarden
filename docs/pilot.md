# Rattle engineering pilot

The community verifier is a read-only process. This pilot covers fictional accounts and disposable assets, at one synthetic site per run. The operator owns the test instance for the interval recorded in the run. No customer identities, live feeds, shared vaults, hosted notifications or real payments belong in this test.

## Service boundaries

```mermaid
flowchart TB
  subgraph Fixture["Disposable namespace"]
    I["IGA and identity records"] --> C["Read-only adapter"]
    V["Two clients on one vault path"] --> C
    T["Payment ledger and receipt"] --> C
  end
  C --> J[("Redacted input journal")]
  J --> E["Rattle worker"]
  E --> R[("Findings")]
  R --> A["Review reader"]
  J --> H["Replay worker"]
  H --> D["Comparison only"]
```

This diagram clarifies the deployment view for the engineering build. Image reuse is a packaging choice. Each role runs as a separate process. A future signed image may contain several entry points. Its evaluation roles must receive no target or delivery credentials.

| Role | Pilot access | Service deployment requirement |
| --- | --- | --- |
| Test operator | Creates and tears down synthetic services inside a fresh network namespace. Can change only fixture data. | Absent in passive deployments. |
| Collector | Reads approved fixture results and submits redacted assertions. | Separate per-source identity and egress allowlist. Append-only intake. |
| Worker | Standard input and output. No key, endpoint, API listener, database connection or delivery code. | Read scoped evidence, write findings. No live outbox role. |
| Review | Reads the exported findings. | Separate reader identity and read-only views. |
| Replay | Receives the same redacted input in a new process. Outputs comparison bytes. | Dedicated historical reader with no live write route. |
| Dispatcher | Excluded from this build. No outbox, network endpoint, key or queue is provisioned. | Disabled by default. If separately approved, only this process can read the live outbox and use a receiver-specific credential and egress rule. |

## Sources of evidence

| Named fixture | Operation and version | Authority and fallback |
| --- | --- | --- |
| governance-lab | Final withdrawal of one assignment on the finance service | The authorised decision and its effective time. A pending vote starts no timer. The assignment alone cannot prove enforcement. |
| shared-vault | Read the same KV object as the agent and the scheduler. Repeat on the original credential before expiry and try fresh issuance. | The local OpenBao process supplies the read and login results. Require explicit rejection, a working independent control and unchanged content. Missing or ambiguous evidence leaves the path unverified. |
| gateway-lab | Attempt to post supplier payment revision 2 | An attempted call only. |
| payments-lab | Post one synthetic payment for a fixed amount and currency, revision 2, with a scope-specific operation and attempt | The SQLite target commits an effect and a receipt in one transaction. A matching target receipt proves this fixture's result only. No receipt means unknown unless an independent durable target record qualifies. No external payment rail exists. |

A case binds the action, grant, resource, principal, intended caller, operation revision, policy and evaluation window. All parties use synthetic identifiers. No credential value or password is an input to the evaluator. The test operator is separate from the verifier. The harness cannot accept a live vault URL. No fixture result authorises an action, a production rollout or a customer test.
