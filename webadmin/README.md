# Web Admin and observability

[Install the preview](../installer/) to use the dashboard. Start with the worker status and outstanding reviews. The dashboard also shows a short identifier for the build, run counts, average processing time, failures and recent audit events. Expand a finding to see which inputs supported it. JSON exports preserve the evidence and native worker digest. Marking a run reviewed records a separate audit event. It never changes the verdict.

## Authentication

The listener binds to 127.0.0.1:8787. Local sign-in uses a generated administrator token in the owner-only configuration. Sessions expire after 30 minutes. Eight failed local sign-ins in a minute trigger throttling. Web requests use a host allowlist and state-changing actions require a session-bound CSRF token. Logout invalidates the local server-side session.

For an isolated SSO lab, register a confidential OpenID Connect client in Keycloak or an equivalent provider. Use the authorisation code flow, PKCE S256 and the exact callback below. Configure an ID token group mapper. Place a trusted HTTPS reverse proxy on the same host and preserve the external Host header. Do not log query strings on the callback route. Restrict the proxy to the authorised lab network.

Add the following fields to the existing `state/config.json`, keeping its generated keys and worker pin. Replace example values and protect the file with mode 0600. Enable SSO only with trusted identity infrastructure.

```json
{
  "url": "https://admin.example.org",
  "oidc": {
    "issuer": "https://identity.example.org/realms/lab",
    "client_id": "midwarden-admin",
    "client_secret": "replace-with-client-secret",
    "claim": "groups",
    "scope": "openid profile",
    "admins": ["/midwarden/admins"],
    "viewers": ["/midwarden/viewers"]
  }
}
```

Register `https://admin.example.org/callback`. Use the issuer exactly as published in discovery. Restart the service after edits. When switching authentication modes or revoking existing sessions immediately, rotate `session_key` to a fresh high-entropy secret and clear the sessions table with the service stopped. Local sign-in is unavailable in OIDC mode. A viewer can inspect and export records. Only an administrator can initiate and review runs. An unrecognised group receives no access. Logout ends the application session. Provider logout and corporate MFA are controlled by the identity provider.

## Monitoring

| Interface | Purpose | Access |
| --- | --- | --- |
| `GET /healthz` | Process liveness | Local or proxy-restricted |
| `GET /readyz` | Database access, worker digest and executable bit | Local or proxy-restricted |
| `GET /metrics` | Prometheus text metrics | Dedicated bearer token |
| `GET /api/v1/events?after=0` | Up to 100 audit events with a continuation cursor | Dedicated bearer token |
| `GET /api/runs/{id}` | Detailed synthetic result and input states | Signed-in viewer or admin |
| JSON lines on standard output | Request ID, action, route, actor, status and timing | Local log collector |

Use `monitor_token` from the protected configuration in an `Authorization: Bearer` header. It cannot run checks, sign in or read the detailed report API. Store the token in a protected file accessible to the collector. A Prometheus scrape example for the same host in local mode follows.

```yaml
scrape_configs:
  - job_name: midwarden
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/midwarden.token
    static_configs:
      - targets: ['127.0.0.1:8787']
```

For OIDC deployments, scrape through the restricted HTTPS origin with the correct hostname. Alert on `up{job="midwarden"} == 0`, increases in `midwarden_worker_failures_total` and unexpectedly old reviews. The dashboard reports worker durations for synthetic runs, separate from web latency. Collect JSON from journald with your existing log forwarder for Graylog or another SIEM. Redact proxy logs and set retention limits at the collector. No external data is sent by default.

## Optional push delivery

Create `state/webhook.json` with mode 0600 and fields `url` (an HTTPS endpoint without query parameters) and `token` (a dedicated receiver bearer token). Run the following under the service account on a timer, for example every minute.

```bash
root="$HOME/.local/share/midwarden"
MW_STATE="$root/state" "$root/current/venv/bin/python" -IB "$root/current/webadmin/forward.py"
```

This process forwards the audit history starting at event one on its first invocation. Each JSON event contains the sequence number, time, action, reference and request ID. Use the Idempotency-Key header to identify repeated events at the receiver. After a 2xx response, the exporter saves its place and moves to the next event. A timeout, redirect or rejection stops the batch and leaves the event for retry. A separate process owns delivery. The Rattle worker has no network role.

## Boundaries

This is a single-host engineering preview. It has no production connector ingestion, database replication, immutable audit store or automatic retention. Monitor disk usage. Scheduled run history and logs need an operator’s retention and backup policy. Verify the real issuer, group mapping, TLS proxy, collector and recovery in a dedicated environment before any rollout. The bundled tests use synthetic records, locally signed identity claims and a simulated webhook receiver.
