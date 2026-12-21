# Native engineering pilot

In December 2026 we tested whether an agent could still sign in after an operator removed one grant. The operator left a second login active. It still worked in all 30 trials. A reviewer could confirm that one route had closed while the agent retained access through another.

We used disposable accounts in isolated midPoint and OpenBao services. We tested payments separately with a simulated ledger in SQLite.

## Reproduce the checks

Follow the [pinned lab instructions](https://github.com/btit-anz/midwarden/blob/fd9dfd65332802ce8527161ca4b8c12befc3c51a/docs/rattle-pilot.md) on a disposable Linux host. Use the native build for the contract checks. Compatibility mode removes proof annotations and exists for comparison. The [wire contract](https://github.com/btit-anz/midwarden/blob/fd9dfd65332802ce8527161ca4b8c12befc3c51a/docs/pilot-wire.md) defines the typed, trusted input.

| Artifact from the recorded run | SHA-256 |
| --- | --- |
| Native Linux x86-64 worker | `edda5e933a866ae28c23205ccbfcc448035663bf4a44c170040f027613718b1c` |
| Decision source | `51090a3e52f57009ae1380dd00ea1d6cb14d0ccfcc58898f465f0b010641cd64` |
| Command-line source | `f9663e119757fed6f4d0bfd640d2954de694da4b3bd9f01889a79963d8536897` |
| Native decision suite outcomes | `09add47eeb6ba029d2148bf933b0ba27852eb7db68780f23b84c63a13258d9c1` |
| 362 fresh replay outputs | `ed455050c5b3942261908fce1f39037c87c2d1482ae4955b886f0ca127c0e683` |
| 362 historical replay outputs | `3188373190b512742b2f0d6e49d63bfdc4f63af8165313755797dda75438ce70` |

## What was measured

The 30-cycle native run on 20 December 2026 recorded median times of 310 ms for denial of the old token, 432.5 ms for a blocked fresh login and 435 ms for the independent control read. These intervals include the test operator and local services. In a separate delayed run, access succeeded 131 ms after the deadline. A denial at 368 ms did not erase the exception.

All five checks of restricted collector permissions returned HTTP 403, including attempted writes, a disallowed governance object and a vault payload. A synthetic payment retry produced no duplicate commit. The worker process checks denied socket creation and file writes.

For the local CPU benchmark, 100 alternating rounds followed five warm-up pairs. The median native time for a batch of 362 records was 17.52 ms, with a 95th percentile of 24.85 ms. The compatibility median was 37.03 ms. The timing includes starting the process, filtering system calls and passing data through pipes. It excluded connectors, web requests, storage and network services. It cannot predict a customer’s throughput.

The local restore took about 74 ms on the same machine. This did not exercise database failover, remote recovery or independent signing-key custody. Web Admin was developed after the recorded experiment and has its own tests.

## Installer and Web Admin verification

The 20 December engineering preview was tested separately from the service exercise.

| Test | Result |
| --- | --- |
| Public source rebuild | Rebuilding the pinned pilot with the existing bootstrapped Rattle compiler reproduced the recorded worker digest and passed all 1,419 vectors. |
| Installer source build | The native build step completed in 462 seconds with an existing Rattle compiler. All 1,419 decision checks and eight dashboard cases passed before activation. This time excludes first-time toolchain setup. |
| Console | All eight synthetic cases ran through the native verifier. A browser session inspected an alternate route, recorded a review and signed out. JSON export returned all eight results. |
| SSO | An isolated Keycloak 26.4.7 realm accepted the administrator and read-only reviewer. A user outside both groups received HTTP 403. The automated suite also rejected a mismatched nonce and denied viewer writes. |
| Monitoring | A Prometheus parser read six metric families. A local HTTPS receiver returned 503 on the first attempt, then accepted four audit events. The retried event kept its identifier. A further export delivered zero events. |

These tests used disposable data and local test services. No corporate identity provider, shared monitoring account or customer system was connected. A clean operating-system installation, service persistence across reboots and production capacity remain separate checks.
