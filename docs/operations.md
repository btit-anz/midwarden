# Govern the first tool call

Start with one low-impact read. In the example, an operations job asks a storage service for its free space. Use your own service, account IDs and expiry. See [OpenAPI](openapi.json), [AsyncAPI](asyncapi.json) and the [test boundaries](coverage.md).

## 1. Establish who can act

Run the commands from the installation root as its owner. The service reads state/config.json and state/governance.json at startup. Preserve the generated keys. Keep both files private. Restart after changing either file or creating principals.

```bash
cd ~/.local/share/midwarden
current/mwctl principal inventory source
current/mwctl principal team-lead owner
current/mwctl principal auditor reviewer
```

Give each integration only its own bearer token over a protected channel. For people, prefer [SSO](../webadmin/). Nominate the account identifier displayed after sign-in. The operator controls the host and can read all local keys. Use separate host administration, protected secrets and independent audit storage where policy requires separation of duties. Do not give an agent access to the installation account.

## 2. Connect a source

Merge this entry into the sources object in governance.json. Use the smallest population that the sender can report completely. The source name must match the source principal. Do not mark a partial inventory complete.

```json
{
  "inventory": {
    "source": "urn:example:workloads", "scope": "storage",
    "kinds": ["asset", "link"], "ttl": 600, "partial": false, "gate": true,
    "minimumByKind": {"asset": 1}
  }
}
```

Optional population floors belong only in `sources.<principal>.minimumByKind`. Set each declared kind to an integer from 0 through 25000. The sum cannot exceed 25000. Positive floors require `gate: true`. Restart after editing. SCIM, routes, policy and top-level floors are rejected. Unknown source profile fields are rejected. Omit the field to retain the previous behaviour.

Every record counts regardless of lifecycle state. Counts alone never establish completeness. A shortfall marks the source partial and blocks calls across gated routes until coverage recovers. Check the `source_shortfalls` summary and `midwarden_source_shortfalls` metric. Maintenance exits 2 on a shortfall. A flagged partial feed stays partial even when it meets the count.

Send a structured CloudEvent to POST /events with the inventory bearer token and content type application/cloudevents+json. Give each snapshot a unique ID, an RFC 3339 time and the declared source. The type is ai.midwarden.inventory.v1. Set specversion to 1.0 as a string and datacontenttype to application/json. The data object includes scope, complete set to true, observed as Unix seconds and facts. Each fact requires a kind, an ID and a timestamp in the at field, expressed in Unix seconds. For an asset include type, mode and state. See the [field definitions](../evidence-v4/contract.py). The fact time precedes or equals the snapshot time, which precedes or equals observation. Resend a failed delivery with the same ID and content. A new snapshot replaces that source’s population.

Check `current/mwctl api coverage`. All required sources must be current. The asset must be active and come from an authoritative source. Use `current/mwctl api impact --input` with JSON such as `{"src":"storage-job"}` on standard input. Add `"mode":"remove","link":"link-id"` to simulate removing one relationship.

## 3. Configure a route

Add one entry to routes in governance.json. Keep mode set to observe during setup. Use a specific HTTPS endpoint under your control. Review the tool description and input schema before accepting the digest from `current/mwctl inspect-tools storage`. For a target requiring exchanged tokens, obtain the definition from its authenticated catalogue and check the digest against that approved definition.

```json
{
  "storage": {
    "enabled": true,
    "actions": ["read"],
    "tools": {"volume_free": "replace-with-reviewed-64-character-sha256"},
    "mcp": {"url": "https://storage.example.org/mcp"}
  }
}
```

The digest covers the entire tool definition in sorted, compact, ASCII-escaped JSON. A changed definition requires a fresh grant. Use a single action per route. Configure the resource server to accept traffic only through the intended gateway. Prevent direct access with the agent’s other credentials.

| Option | Configuration |
| --- | --- |
| HTTPS service | Set url, optional ca file and optional token. If using mutual TLS, add svid with id, domain and absolute file paths for cert, key and bundle. Provide intermediates if needed. Arrange certificate renewal outside midWarden. A top-level svid is available for the check-svid operation. |
| Directory | Add top-level scim with the SCIM base url, scoped token, ttl and optional autoRefresh. Add group to the route to require direct membership. Run sync-scim before the first call. |
| Token exchange | Add exchange to the route with url, clientId, clientSecret, issuer, audience, publicKey file, allowedScopes array, requested scope string and optional maxLifetime in seconds. A delegated call requires an exchange and a configured actor matching the asset. The returned token must identify that actor. The subject must match the returned token. |
| External policy | Add policy to the route with the service base url and credentials. The gateway posts a single evaluation with a digest of the arguments. The inbound advisory endpoint expects the actual arguments. It denies chained requests that require another policy decision. |
| Session events | Set top-level ssf with issuer, audience, publicKey file and optional maxAge in seconds. POST a signed RS256 security event token to /signals with the opaque session identifier in sub_id. Use unique session IDs and never recycle them. |

## 4. Approve one task

Register a grant in Web Admin or use `current/mwctl api nominate --input`. Supply the exact tool arguments, owner, expiry and task fields listed in [OpenAPI](openapi.json). Use the directory user ID for subject when using a group. The service retains a digest of the arguments. Avoid putting secrets or personal information in identifiers.

1. The named owner accepts the nomination. A different reviewer certifies it. Each write requires the current record version. Refresh grants after each change.
2. The administrator rotates the key. Deliver the one-time value to the intended workload. A new key invalidates its predecessor. The default lifetime is one hour or the remaining review window, whichever is shorter.
3. The reviewer approves the specific run and request for sensitive, delegated or external calls. Approval lasts at most five minutes and applies to the current grant version.
4. Only after checking the route and controls, set mode to enforce and restart. The gateway requires both this mode and an enabled route. A changed route requires a new grant.

Use `current/mwctl mcp` for read-only inspection. For a governed call, copy product/gateway.py to the agent host. Run `python3 gateway.py /private/bridge.json` as the MCP stdio command. Use owner-only regular files. The bridge configuration contains url ending in /invoke, credentialFile, the complete approved tool object under tool, and binding. The binding contains grant plus all nomination scope fields except id, owner, until and arguments. Supply subjectTokenFile for token exchange and actorTokenFile when the issuer requires a separate actor token. Set run to a unique approved run ID. The MCP request ID becomes the request reference. The bridge reads the actual arguments from tools/call. An observation never returns a tool result.

## 5. Close access safely

Revoke the grant to invalidate its gateway key immediately. Inspect jobs and target records. After revocation, an administrator can reconcile an uncertain or interrupted request older than two minutes with its task ID, outcome and independent evidence reference. Check the actual target before recording applied or not-applied. Never retry blindly.

By default, confirm checks local closure only. To disable a dedicated account, first allow that exact asset ID in scim.disableAccounts, set scim.allowDisable to true and set the route’s disableAccount to the same ID before granting access. This requires a group, enforcement mode, an enabled route, an ETag for changes and no other active grant for the same asset. Confirmation issues a conditional PATCH if needed and reads back the account. Test the old credential at the target and verify that an independent control still works. Investigate remaining sessions, alternate accounts and saved copies. Retire the grant after review.

The API returns 400 for invalid or stale records, 401 or 403 for missing access or blocked calls, and 503 for dependency failures. A lost response may mean the target acted. Consult the task record before deciding what to do next.

## Target evidence in the operational report

Add this optional field to governance.json and restart the service. Use opaque
identifiers only. Never supply credentials, secrets or personal information.
Each receipt must repeat the operation, revision, source and route exactly
and include a durableReceipt reference.

```json
{"targetEvidence":[{"operation":"read","revision":"rev1","source":"source1","route":"primary","receipt":{"operation":"read","revision":"rev1","source":"source1","route":"primary","durableReceipt":"opaque-ref"}}]}
```

The report returns raw row counts, not distinct receipts. Each duplicate or
reused reference counts separately. A match is unverified. Verify provenance
independently before relying on it. Missing, invalid and mismatched references
count as unknown. Absent and empty lists intentionally mean zero configured
rows. Null, non-list inputs and lists over 1000 rows set invalid_batch to true
and both counts to zero. None of these counts establishes enforcement.

## Versioned inventory

Example source profile for two assets
```json
{"ttl":600,"gate":true,"partial":false,"scope":"workloads","source":"urn:mw:local","kinds":["asset","link"],"scope_version":"v1","population_digest":"ecc2d5dd1f95b0e98ca5dfd681de7f9e4d8e1cbc49c898a75096961af3c5250b"}
```

Set both fields together on a gated source. Generate the lowercase SHA-256 digest from an independently approved roster, never from the incoming event.

```python
import hashlib, json
members = sorted([["asset","service"], ["asset","second"]])
print(hashlib.sha256(json.dumps(["urn:mw:local","workloads","v1",members],ensure_ascii=True,separators=(",",":")).encode("utf-8")).hexdigest())
```

Use unique kind/id pairs. This checks membership only. It cannot establish true completeness or verify attributes. For approved changes rotate the nonblank scope_version (1–128 characters) and digest together, restart and submit a complete newer snapshot with matching data.scope_version. Drift makes coverage partial and increments source_shortfalls until recovery. Unversioned profiles retain the previous behavior.

Rejected drift returns HTTP 400 and records scope_drift once in the audit feed and integrity journal. Older drift cannot invalidate a newer binding. Equal-time drift blocks access. Reusing an event ID with different content is invalid. A newer complete matching event with a fresh ID restores coverage.
