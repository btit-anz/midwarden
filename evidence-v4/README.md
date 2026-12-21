# Run the evidence verifier

Use this module when you want to check your own records. For an example that needs no directory or policy service, use the [Web Admin preview](../installer/). The installer runs an older version of the worker.

## Build and test

Use an isolated build machine with Git, Bazel, Python 3.11 or later and the bootstrapped Rattle compiler. Set `RATTLE_SOURCE` to the compiler checkout pinned in the [build manifest](https://github.com/btit-anz/midwarden/blob/fd9dfd65332802ce8527161ca4b8c12befc3c51a/rattle/upstream.commit). Run these commands from this directory.

```sh
set -eu
mkdir -p .bin
build=$(mktemp -d)
bash native/build.sh "$build/base"
install -m700 "$build/base/.local/midwarden" .bin/mw-native
python3 -B -m unittest test_policy test_interop
```

The build retrieves the pinned community code, adds the [Rattle functions](native/functions.rt) and compiles a native worker. A missing or incompatible worker stops the review.

## Check direct group memberships

Use a directory you administer. Set `MW_SCIM_TOKEN` through a secret manager with read access to schemas, users and groups. Supply your provider’s SCIM base URL. Protect the output because it contains directory identifiers.

```sh
umask 077
python3 interop.py scim https://directory.example.org/scim/v2 > review.json
```

The client uses HTTPS GET requests. It reads the schema list and requests pages of users and groups. It rejects redirects, repeated identifiers, inconsistent totals and incomplete pages. A changing directory can still produce an inconsistent view. Repeat the review if the directory changed during collection.

For each direct membership, **supported** means the listed user has an active account. **Exception** means a disabled account still appears in a group. **Inconclusive** means the account status or member identity is unclear. An omitted member list appears separately. The client cannot determine effective access, resolve nested groups or identify an AI agent from its name.

## Compare an AuthZEN decision with an application result

Provide two records from independent, trusted sources in a single JSON document. The wrapper fields identify the source, run and request. Only the policy request and response use the AuthZEN format. The application supplies its own `allowed` value. Use the same request details, including context, in both records.

```json
{
  "policy": {
    "run": "batch-6", "requestId": "step-3", "source": "policy-service",
    "request": {"subject":{"type":"user","id":"u1"},"action":{"name":"read"},"resource":{"type":"file","id":"f1"}},
    "response": {"decision": true}
  },
  "target": {
    "run": "batch-6", "requestId": "step-3", "source": "file-service",
    "request": {"subject":{"type":"user","id":"u1"},"action":{"name":"read"},"resource":{"type":"file","id":"f1"}},
    "allowed": false
  }
}
```

Save the example as `pair.json`, then run `python3 interop.py authzen < pair.json`. The policy allowed the read and the application refused it. The result is **exception**. Two denials agree, so always read the two decisions alongside the comparison. Supply a null response for a timeout. The tool reports **inconclusive** if a decision is missing or the requests differ. It cannot authenticate the sources or confirm delivery.

## How the worker evaluates evidence

Python matches records and sends the worker 16 unsigned 32-bit words per check. The first two identify the format and rule. Remaining words carry evidence states or timestamps. The native worker returns a four-byte result. For a withdrawal, a denial on one route may still leave another route open. Missing evidence cannot confirm withdrawal.

See [coverage and test limits](../docs/coverage.md) before using a finding in an access review.
