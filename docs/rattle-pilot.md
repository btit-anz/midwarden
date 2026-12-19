# Run the Rattle verifier

This branch is a research build for trusted synthetic examples on x86-64 Linux. It has no enforcement feature. Use a disposable machine. Do not expose it to production credentials, endpoints, untrusted modules or customer data.

## Build

Use the [Rattle source](https://github.com/anthropics/rattle) at the exact commit in `rattle/upstream.commit`. Follow its bootstrapping instructions, including the final byte comparison and smoke test. Keep the checkout outside this project. Provide its root as RATTLE_SOURCE or use the default $HOME/rattle. Use Bazelisk, Python 3.11 or later, libseccomp 2, OpenSSL 3, curl, tar, unshare, iproute2 and hostname. Run as a non-root user.

```sh
export RATTLE_SOURCE="$HOME/rattle"
bash rattle/build.sh native
python3 -B pilot/check.py .local/midwarden .local/first-suite
python3 -B pilot/portability.py .local/midwarden
```

The native command verifies the pinned source revision, compares the two final compiler binaries with the installed one, then asks Bazel to build the contracted library and the CLI with proofs enabled. The contracts concern specific decision functions. A successful build alone cannot establish the truth of an external event. See [upstream limitations](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md).

The optional `compatibility` mode uses rustc on scratch copies of exactly the same bodies. It removes only Rattle attributes and contract lines from those copies. It cannot check the Rattle proofs and names its binary `midwarden-compat`. The native path never falls back to this mode.

## Run the full synthetic exercise

The tools script downloads digest-pinned archives into a new folder. Review the download locations and digests first. The lab needs user, network and UTS namespaces. If a namespace cannot be created the service run fails closed. Each invocation requires a new results folder.

```sh
mkdir -p "$PWD/.local"
bash pilot/tools.sh "$PWD/.local/tools"
bash pilot/run.sh native "$PWD/.local/tools" "$PWD/.local/run-01"
python3 -B pilot/inspect.py .local/run-01/shared/observations.jsonl 1
```

The operator creates a disposable midPoint instance with its embedded test database and an in-memory OpenBao instance in a network namespace containing only loopback. It uses two service identities on the same target. It reads back the midPoint change and explicitly performs a separate fulfilment action at the vault. This tests the evidence path. It does not demonstrate a production provisioning connector or a native two-approver workflow.

The primary client uses one synthetic userpass login per cycle. The operator applies a deny policy to its grant and removes that login while preserving the shared object and control policy. It requires the original token to have positive time remaining. A login error alone is ambiguous, so the operator also verifies absence at the issuer, tests new issuance for the control and verifies recovery after reset. The alternate login belongs to the same workload by fixture configuration.

The primary run records 30 cycles and 10 damaged copies of each cycle. A separate run tests scoped collector access and delayed enforcement. The payment target is a local SQLite ledger. Signatures, anchors and the WIT component are laboratory demonstrations. The test checkpoint is kept outside the journal in the same test directory. Production needs independent key custody and immutable external storage.

```sh
python3 -B pilot/replay.py .local/midwarden .local/midwarden-compat \
  .local/run-01/shared .local/run-01/qualification/late.bin
```

## Responsibility and assurance

| Path | Role |
| --- | --- |
| rattle/engine/src/lib.rt | Total Rattle functions for evidence states, authority, timing, withdrawal, payment and mandatory conditions. |
| rattle/cli/src/main.rt | Rattle program in the Rust dialect. Framing, scope and identity binding, duplicate detection, derivation, observation windows and output. |
| pilot/ | Test-only service operators, data marshalling, independently generated expected outcomes, replay and process controls. |
| conformance/ | A WIT contract and known WebAssembly round-trip fixture. No third-party module is fetched or activated. |

The worker accepts only typed records from its trusted host. The test host assigns source, proof and grade. Raw transport data must never be passed off as a verified assertion. Evidence provenance is part of the integration contract. The pilot supplies test aliases for the sponsor, owner, delegator and agent configuration. It cannot establish those relationships for a real deployment.

Read the [service boundaries](pilot.md), [wire format](pilot-wire.md) and [withdrawal example](withdrawal.md) before interpreting findings.
