# midWarden 0.6 release verification

[Application revision fb22dc6](https://github.com/btit-anz/midwarden/tree/fb22dc6b041ab1cf7bf11f17ff74f53c3874c1a8) · Debian 13 amd64 · CPython 3.13 · December 2026

The public installer deployed the service on BTIT infrastructure. The exercise used a separate account, an isolated identity realm and a protected tool that measured real free space on the service volume. No production permissions changed.

## What we checked

| Area | Observed result |
| --- | --- |
| Installation | The published command fetched the pinned archive, verified the native worker and installed hash-pinned Python packages. All 19 evidence and interoperability tests and 12 application tests passed. |
| Upgrade | The upgrade switched the release directory, preserved the existing configuration and kept the audit chain intact. The systemd service and maintenance timer stayed active. |
| First use | Web Admin showed local workloads. An administrator assigned a finding. The service refused an outdated assignment, a form without the session check and unauthenticated metric access. |
| Recovery | A separate instance restored the database, assignment and matching audit history. It had no previous browser sessions. |
| Access rules | Native checks traced a two-link path. Removing one link in a simulation removed the expected downstream access. Conflicting duties prevented certification. An overdue review suspended the key. |
| Identity | Keycloak assigned administrator, viewer, owner and reviewer roles. A user without an assigned group could not sign in. SPIRE supplied an X.509 identity for mutual TLS. |
| Evidence | A duplicate inventory event and an older snapshot left the latest inventory intact. A signed revocation changed an access decision from allow to deny. The receiver rejected the wrong audience. |
| Agent request | The gateway rejected a changed purpose, recipient or argument and refused the replaced key. With the approved binding, the agent obtained one disk reading through the policy service, Keycloak exchange and protected tool. A replay did not produce another read. |
| Revocation | The gateway stopped accepting the key. A conditional SCIM update disabled the account. A separate directory lookup confirmed the status. The tool rejected the old token while a control account could still read. |
| Operations | The operator could query all twelve read operations. The MCP interface exposes eight read-only tools. The service rejected management writes by a reader. |

## Installation conditions

Use an ordinary account with an executable installation directory. A directory mounted with `noexec` prevented the native worker from starting. The installer stopped before activating the release. Choose a normal application directory permitted by your host policy. A second isolated build host could fetch the GitHub archive but timed out reaching the distribution website. Check outbound access to the release site, GitHub, PyPI and the package file host before installation.

## Recheck a release

Download the published script and compare its revision and archive digest with the expected version. Download the archive at that revision from GitHub and check its digest before extraction. The installer checks both the compressed and uncompressed worker. Keep a trusted copy of the release references outside the installation.

| Item | SHA-256 |
| --- | --- |
| GitHub source archive | `fc655cc3a8822f808a356e8e9ff12518f5cedc5241a220298452154f1af5f332` |
| Compressed Rattle worker | `b70bcfe281084f32ed895587b5821f11fd7176b2e89043e68b19f401a243690a` |
| Native executable | `49c05846e73d0e7c33da6a96cfd50d99384359be76d528799593dcf149b50327` |

The directory, policy service and protected resource used BTIT endpoints. This exercise establishes the behaviour of that route. It does not establish compatibility with a SailPoint or Okta tenant, universal revocation, formal verification of the entire stack, high availability or a performance limit. See [standards and limits](coverage.md) and [operator instructions](operations.md).
