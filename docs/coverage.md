# What can midWarden verify?

A ticket records a decision. A target log shows which account got through. A delivery record can tell you who received an answer. A reviewer needs all three to establish what happened.

## Release 0.6

The [installer](../installer/) deploys the service, native policy worker, Web Admin, CLI and gateway. It starts with a local inventory. Connect external services explicitly. The [operator guide](operations.md) covers this process. The BTIT deployment also uses a private PostgreSQL observer with internal feeds, including midPoint. It remains passive.

## Standards in priority order

| Priority and interface | What ran on BTIT infrastructure | Boundary |
| --- | --- | --- |
| 1 · [SCIM 2.0](https://www.rfc-editor.org/rfc/rfc7644) | Read schemas, users and groups across pages. Check direct membership. Apply a conditional PATCH and read back a disabled account. | BTIT directory endpoint. No nested group expansion or general provisioning. |
| 2 · [SPIFFE](https://spiffe.io/) | Validate a SPIRE X.509 SVID, its key, chain and trust domain. Use mutual TLS. Check a renewed certificate and reject another domain. | Operators supply the certificate files. No federation or built-in Workload API client. |
| 3 · [OAuth token exchange](https://www.rfc-editor.org/rfc/rfc8693) | Exchange a subject token through Keycloak. Validate the returned token and use it at a protected tool. | Restricted RS256 JWT profile. Multiple actor hops across providers remain untested. |
| 4 · [OpenID AuthZEN](https://openid.net/specs/authorization-api-1_0-final.html) | Request and serve a single evaluation. Deny the same request after a signed session revocation. | Custom context. No search or batch endpoint. |
| 5 · [MCP](https://modelcontextprotocol.io/) | Exercise eight read tools. Send one approved disk query via stdio and HTTPS. Reject a replay and changes to arguments, purpose and recipient. | JSON responses over HTTP. No SSE. Direct application routes need independent controls. |
| 6 · [CloudEvents](https://cloudevents.io/) and [AsyncAPI](asyncapi.json) | Ingest structured snapshots, ignore repeated or older events and export a batch of audit events. | Complete configured snapshots and pull-based audit. No message broker. |
| 7 · [OpenID CAEP](https://openid.net/specs/openid-caep-specification-1_0.html) | Accept a signed session-revoked event, handle a duplicate and reject the wrong audience. | One configured issuer and one event type. No SSF stream management. |

The end-to-end run used an isolated Keycloak realm, SPIRE and a BTIT service with a SCIM directory, policy endpoint and a real disk-capacity tool. A second control account remained usable after revocation. The tool rejected the first account’s old token. This is a target-specific result. Neither a gateway decision nor a directory read-back proves that a cached token has stopped working everywhere.

The private SailPoint reader still needs an authorised tenant. Cross-provider tests with SailPoint and Okta remain open. No vendor or standards certification is claimed.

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

The [Rattle library](../evidence-v4/native/functions.rt) and [native runner](../evidence-v4/native/main.rt) check reachability, delegation, time limits, review transitions, conflicting duties, risk, task binding and dispatch. The native build checks explicit contracts on selected functions. It does not prove the whole deployment correct. [Python](../webadmin/kernel.py) prepares facts, persists state, checks credentials, applies protocol safeguards and reports findings. The earlier [lab report](native-pilot.md) describes a different build.
