# Trusted worker interface v1

A local binary interface between the fixture host and the Rattle worker. All numbers are unsigned little-endian 32-bit integers. A batch is one or more cases, up to 4 MiB. Each case has one header of 32 words followed by 0–128 observations of 32 words each. The CLI rejects bad framing before emitting a batch. All identifiers are nonzero case-local symbols bound by the host. They are unrelated to bearer credentials. Times are milliseconds relative to the UTC origin of the case. The UTC origin and source versions travel in the observation record.

| Offset | Header | Observation |
| --- | --- | --- |
| 0–3 | 0x4d570001, kind (1 withdrawal or 2 payment), site, case | slot, authenticated source role, grade, proof accepted |
| 4–7 | target, operation, revision, agent | site, case, target, operation |
| 8–11 | control, grant, action, configuration | revision, principal, grant, action |
| 12–15 | effective change or execution, deadline, as-of time, credential expiry | configuration, observed, ingested, event time |
| 16–19 | credential alias, owner, domain, initiator | valid until, credential alias, domain, outcome |
| 20–23 | resource, amount in minor units, numeric currency, control credential alias | reason, approver or delegator, amount, currency |
| 24–27 | attempt, policy, control grant, trust snapshot | attempt, policy, resource, trusted clock |
| 28–31 | sponsor, delegator, control window, row count | owner, trust snapshot, source event identifier, sponsor |

Slot numbers follow the table in `pilot/wire.py`. Roles 1–8 represent governance, identity, target access, credential issuance, policy, gateway, application and runtime. Grades 1–4 represent inventory, source report, signed issuer and target receipt. Proof and clock flags require exactly 1. Outcomes are 1 affirmative, 2 negative and 3 pending. Reasons are 0 missing, 1 observation, 2 explicit denial, 3 corroborated issuance refusal, 4 durable commit and 5 durable rejection. Other combinations are gaps.

Each result starts with 24 words. Word 0 is reserved. Words 1–15 are slot states. Word 16 is the verdict. Words 17–23 are first qualifying denial, last recorded success, discarded count, conflict flag, late access flag, obligation failure flag and pending vote. Each observation adds one disposition word in original order. State 0 means unknown, 1 true, 2 false and 3 conflict. Higher disposition codes explain a gap or pending vote. The decoder preserves the source and event references.

| Verdict | Meaning |
| --- | --- |
| 0 | Inconclusive. A required observation is absent, invalid or ambiguous. |
| 1 | Supported only for the tested operation or route and time. |
| 2 | Exception. A proved violation survives later observations. |
| 3 | Pending. No final change was evidenced. |
| 4 | Conflict requiring review. |
| 5 | The original route was withdrawn but a valid alternate was observed. |

The fixture sends a new case for each decision revision. Any future persisted version must retain its prior record. The integer layout is internal. It does not replace the application schema or the WIT extension boundary.
