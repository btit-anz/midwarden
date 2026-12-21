# What counts as evidence of withdrawal?

Two test agents can read the same sample report. At 10:00 UTC the administrator withdraws the first agent's access. The policy allows two minutes for enforcement. The second agent should continue to work.

| Time in UTC | Event | Interpretation |
| --- | --- | --- |
| 09:59:30 | Both agents can read the report | Baseline established |
| 10:00:00 | The governance system records withdrawal for agent A | Enforcement is pending |
| 10:02:05 | A still reads the report | Access persisted beyond the deadline |
| 10:03:10 | A receives an explicit policy denial and B succeeds | Denial observed on that path, after the deadline |

Preserve both observations. The later denial does not erase the earlier exposure. We know access changed between the two attempts. We cannot tell exactly when.

## Evidence to retain

Record who acted, which credential they used, what they tried to do and how the application responded. Link the case to the original event. Keep the deadline, the time of the attempt and the time you collected the record separate. Include the result for the second agent so a reviewer can check for an outage.

Report alternate routes and untested credentials separately. A missing target event, an expired session, a general outage or a failed control leaves the result inconclusive. If the account never had access, a denial alone cannot establish withdrawal.

## Safe operation

Use synthetic identities and a harmless fixture for active tests in a disposable environment. Production collectors should begin with read-only decision events. Do not replay a live user's credential, read a production secret or store authentication material in an evidence record.
