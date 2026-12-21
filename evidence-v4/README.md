# Evidence verifier · 0.4 source

The community verifier accepts typed evidence. The native Rattle predicates combine independently collected propositions for authority and withdrawal. The Python interpreter resolves graph paths, eligibility, scope, timestamps and conflicting sources before calling the native evaluator. This source is independent of hosted collectors and the commercial control plane.

## Reproduce the checks

Use a trusted builder with Git, Bazel, Python 3.11+ and the pinned, bootstrapped Rattle compiler available in the base project's rattle/upstream.commit. Set RATTLE_SOURCE to that checkout. From this directory run the following on an isolated host.

~~~sh
set -eu
mkdir -p .bin
build=$(mktemp -d)
bash native/build.sh "$build/base"
install -m700 "$build/base/.local/midwarden" .bin/mw-native
python3 test_policy.py
~~~

The build checks out the pinned community baseline before adding the MW03 predicates. The tests explicitly pass the compiled executable path. The pre-existing one-command installer continues to serve the separate lab preview. No live connector, credential, tenant or network receiver is part of this module.

## Interpretation

Each input frame consists of 16 little-endian 32-bit words. The first two are the format identifier and evaluation mode. The following 14 propositions represent missing, satisfied, failed or conflicting evidence. A four-byte verdict distinguishes an inconclusive result, support, exception, pending decision, conflict or closure of one path only.

Re-evaluate at the moment of use. An authenticated login does not by itself authorise a particular transaction. Evidence from a partial source cannot establish a complete withdrawal. A denial on the old path is insufficient if another path still succeeds. A native contract cannot ensure that a remote source reported the truth or captured every route. Keep this module in observation mode until the integration has been qualified.
