# Web Admin and monitoring

[Install the service](../installer/). Sign in to inspect coverage, assign a finding and follow a workload back to its source. Open a managed grant to see its owner, reviewer, expiry and allowed task. Review and revocation invalidate the current key.

## Authentication

The listener binds to 127.0.0.1:8787. Local sign-in uses a generated administrator token in the owner-only configuration. Sessions expire after 30 minutes. Eight failed local sign-ins in a minute trigger throttling. Web requests use a host allowlist and state-changing actions require a session-bound CSRF token. Logout invalidates the local server-side session.

For single sign-on, register a confidential OpenID Connect client in Keycloak or an equivalent provider. Use the authorisation code flow, PKCE S256 and the exact callback below. Configure an ID token group mapper. Place a trusted HTTPS reverse proxy on the same host and preserve the external Host header. Do not log query strings on the callback route. Restrict the proxy to the authorised network.

Add the following fields to the existing `state/config.json`, keeping its generated keys and worker pin. Replace the example values and protect the file with mode 0600. Enable SSO only with trusted identity infrastructure.

```json
{
  "url": "https://admin.example.org",
  "oidc": {
    "issuer": "https://identity.example.org/realms/lab",
    "client_id": "midwarden-admin",
    "client_secret": "replace-with-client-secret",
    "claim": "groups",
    "admins": ["mw-admins"],
    "owners": ["mw-owners"],
    "reviewers": ["mw-reviewers"],
    "viewers": ["mw-viewers"]
  }
}
```

Register the callback at `https://admin.example.org/callback`. Use distinct accounts and groups. The first matching role wins in the order administrator, reviewer, owner and viewer. The signed-in user can copy the displayed account identifier for nomination. Restart after changes. Local passwordless token sign-in is disabled with OIDC. Keep a protected recovery path to the host.

## Monitoring

Check /healthz for liveness and /readyz for database and native worker readiness. Use the monitor bearer token for /metrics, /api/v1/events and /api/v1/cloudevents. Poll with the after parameter. Retain the last acknowledged event ID for /events or sequence for /cloudevents. Keep exported records in a separately protected store. Investigate stale sources, failed checks, uncertain calls and unassigned high-severity findings. See the [operator guide](../docs/operations.md).
