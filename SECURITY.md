# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected plugin version and PHP / WordPress / Gravity Forms versions.
- Clear reproduction steps or proof-of-concept request payload (redacted of live credentials).
- Potential impact and suggested remediation, if known.

We acknowledge security reports within 2 business days and coordinate disclosure once a fix is released.

## Security Design Guarantees

- **API origin lock:** All Merchant API requests target `https://api.paymos.io` over TLS 1.2+ with HTTP redirects disabled (`redirection = 0` / `CURLOPT_FOLLOWLOCATION = false`).
- **Hosted Checkout allowlist:** Redirect targets are strictly validated against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
- **Webhook integrity:** Strictly verifies `X-Webhook-Signature` in constant time across primary and optional rotated `whsec_*` secrets with configurable replay tolerance (`0..86400s`), 1 MiB streaming cap, RFC 9457 `ProblemDetails` errors (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`), zero secret-presence oracles, idempotent event deduplication, and fail-closed `entry_id`/`invoice_id` binding.
- **Secret hygiene:** Admin credential fields (`api_secret`, `webhook_secret`, `previous_webhook_secret`) are write-only and are never echoed back in clear HTML or logs.
