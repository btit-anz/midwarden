# What can midWarden verify?

Suppose an administrator removes an agent’s access to a report. The ticket says “complete”. Can the agent still read it?

The ticket tells you what the administrator intended. The application log tells you which account tried to read the report and what happened. An answer sent to a user requires a separate delivery record. midWarden helps a reviewer keep those three facts separate.

## Choose the right version

| Where you are | What you can do | Where the evidence comes from |
| --- | --- | --- |
| [Web Admin preview](../installer/) | Run eight examples, inspect results and record a review | Fixed examples on your machine |
| [Community source](../evidence-v4/) | Build the native worker, check supplied records, read a SCIM directory or compare two recorded decisions | Your own inputs or the included regression tests |
| BTIT internal service | Inspect workloads, follow known access paths, check source freshness and assign a finding | Restricted read-only feeds from BTIT systems, including midPoint |
| [Separate service lab](native-pilot.md) | Reproduce an access withdrawal with two accounts | Disposable midPoint and OpenBao services |

The internal service has 16 API operations and eight read-only MCP tools. Operators can inspect inventory, source coverage, findings, withdrawals and underlying records. They can also trace a record to its source, view a summary or simulate an access change. Operators use the management API or dashboard to assign a review. Applications still enforce access.

## Standards in priority order

| Priority | What runs | What remains |
| --- | --- | --- |
| 1 · [SCIM 2.0](https://www.rfc-editor.org/rfc/rfc7644) | [Reader](../evidence-v4/interop.py) requests schemas, users and groups. [Rattle](../evidence-v4/native/functions.rt) checks direct membership against account status. | Test a live provider. Nested groups, agent identification, provisioning and write-back are outside this reader. |
| 2 · SPIFFE | Planned | Verify workload identities and trust domains across certificate rotation. |
| 3 · OAuth 2.0 Token Exchange | Planned | Follow a subject and successive actors through an actual exchange. Sign-in alone cannot establish delegation. |
| 4 · [OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0-final.html) | [Offline comparison](../evidence-v4/interop.py) of a single recorded decision and a target result | Collect both records independently from a live deployment. No decision endpoint or enforcement point ships here. |
| 5 · MCP | Internal read-only server over standard input and output | Trace calls that other agents make, including retries and application outcomes. |
| 6 · CloudEvents and AsyncAPI | Planned | Define channels and test duplicate and out-of-order events. |
| 7 · OpenID SSF and CAEP | Planned | Receive session change signals and verify the result at the application. |

The standalone checks do not feed the internal dashboard automatically. The public installer includes an earlier worker. No standards certification or end-to-end vendor interoperability claim follows from the tests.

## Which rules have tests?

[Policy tests](../evidence-v4/test_policy.py) exercise individual behaviours. The numbers refer to the architecture review. A passing test covers only the behaviour in the middle column.

| Test | What the code checks | What still needs operational evidence |
| --- | --- | --- |
| T23 | Activity from an unregistered agent | Which systems and agents the collectors can see |
| T24 | Referral when the owner and backup are inactive | Acceptance by a replacement owner |
| T25 | Pending credential work and missing confirmation after ticket closure | Issuance, retry and reconciliation with a real provider |
| T26 | A late success survives a later denial | A full certification, revocation and target check |
| T27 | Shared callers and conflicting permissions in a proposed change | Actual rights after the change |
| T28 | An expired assignment cannot authorise a task under a different assignment | An independently traced partner job |
| T29 | A changed recipient, record or tool invalidates the original approval | Delivery to the intended person |
| T30 | A blocked gateway and another successful route can coexist | Coverage of other credentials and routes |
| T31 | API rights may remain after group removal | Complete checks across sessions, roles and emergency access |
| T32 | Unexpected fields and conflicting records cannot support a decision | Recovery after an upstream filter silently removes part of the population |

## Where the rules run

The [Rattle functions](../evidence-v4/native/functions.rt) evaluate withdrawal evidence, ownership, review deadlines, direct SCIM memberships and agreement between two decisions. The [Python code](../evidence-v4/rules.py) still resolves identities, follows links, matches approvals to actions, checks for conflicting duties and produces findings. Moving those remaining policy rules into Rattle is unfinished.

BTIT reads a limited set of midPoint records. The internal SailPoint adapter still needs an authorised tenant. The proposed combinations of midPoint and SailPoint with Keycloak and Okta have yet to pass end-to-end tests. The service cannot automatically revoke an agent’s access or prove that every possible route has closed.
