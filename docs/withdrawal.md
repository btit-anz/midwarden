# What counts as evidence of withdrawal?

Consider two synthetic agents using the same service. Both can read the same non-sensitive test fixture. At 10:00 UTC the administrator withdraws the first agent's access. The policy allows two minutes for enforcement. The second agent should continue to work.

| Time in UTC | Event | Interpretation |
| --- | --- | --- |
| 09:59:30 | Both agents can read the fixture | Baseline established |
| 10:00:00 | The governance system records withdrawal for agent A | Enforcement is pending |
| 10:02:05 | A reads the fixture successfully | Access persisted beyond the deadline |
| 10:03:10 | A receives an explicit policy denial and B succeeds | Denial observed on that path, after the deadline |

Preserve both observations. The later denial does not erase the earlier exposure. These samples bound the change in observed behaviour. They do not establish its exact time.

## Evidence to retain

Record the case identifier, stable identity and target identifiers, resource, action, credential class, policy deadline, observation time, evidence source, decision and control result. Retain a reference to the source event and distinguish observation time from collection time.

Report alternate routes and untested credentials separately. A missing target event, an expired session, a general outage or a failed control leaves the result inconclusive. If the account never had access, a denial alone cannot establish withdrawal.

## Safe operation

Use synthetic identities and a harmless fixture for active tests in a disposable environment. Production collectors should begin with read-only decision events. Do not replay a live user's credential, read a production secret or store authentication material in an evidence record.
