# Paymos Payments for Gravity Forms

Zero-dependency PHP 8.1–8.4 payment add-on for [Gravity Forms](https://www.gravityforms.com/) powered by the [Paymos Merchant API v1](https://paymos.io/docs/overview).

## Overview

- **Custodial double-entry ledger:** Unified merchant balances per asset with no forced conversion, no cards, no fiat bank off-ramps, and no rolling reserves.
- **Supported settlement assets:**
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places)
  - **1 gold-backed asset:** `XAUT` (6 invoice decimal places; kept strictly separate from stablecoins)
- **Mainnet networks:**
  - **13 deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` (deposit-only), `SUI` (deposit-only), `PLASMA`
  - **11 withdrawal and Payment Channel networks:** `NEAR` and `SUI` are deposit-only
- **45 ISO 4217 fiat invoicing currencies:** 0-decimal (`JPY`, `KRW`, `VND`, `CLP`), 3-decimal (`BHD`, `KWD`), and 39 two-decimal currencies ([Supported Currencies](https://paymos.io/docs/supported-currencies)).
- **Transparent fees:** **1.0%** standard incoming processing fee per settled transfer (configurable 0–100% payer pass-through), reduced down to **0.3%** on request for high-volume merchants; **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Pricing](https://paymos.io/pricing).
- **Self-serve onboarding:** Start in Sandbox (`pk_test_*`) or Production (`pk_live_*`) on the single shared host `https://api.paymos.io` with no KYC/KYB gating at sign-up.

## Security Architecture

- **Zero runtime dependencies:** Loads cleanly via `require_once` from `gravityforms-paymos.php` on WordPress 6.2+ / Gravity Forms 2.7+ / PHP 8.1–8.4 without requiring Composer. Gracefully no-ops if Gravity Forms is inactive.
- **Canonical HMAC-SHA256 request signing:**
  - Single locked API origin `https://api.paymos.io` (loopback HTTP `127.0.0.1`, `localhost`, `[::1]` allowed only via explicit opt-in for isolated tests).
  - `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp: {unix_seconds}`.
  - Empty body hashes to `""` (never `sha256("")`), RFC 3986 encode-before-sort query canonicalization, and 6-pass percent-decoded path & route/role/environment enforcement (rejecting `;` / `%3B` / `%253B` matrix parameters, dot traversal, signed `/v1/time*`, `wgt_*` widget keys, and live/test mismatches).
- **Strict Hosted Checkout URL allowlist:** Verifies returned `payment_url` strictly against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` before redirecting form respondents.
- **Hardened webhook verification (`?callback=gravityforms-paymos` & `/wp-json/paymos-gf/v1/webhook`):**
  - Strictly `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]` (`t > 0`), rejecting duplicate headers and non-canonical aliases.
  - Non-short-circuiting constant-time `hash_equals` across all `(secret, v1)` pairs with primary + rotated previous `whsec_*` secret and configurable replay tolerance `0..86400s` (default `300s`).
  - 1 MiB streaming body cap before buffering, RFC 9112 framing validation, strict UTF-8 & duplicate-key JSON rejection, idempotent `event_id` deduplication, and fail-closed `entry_id`/`invoice_id` binding.
  - Uniform RFC 9457 `application/problem+json; charset=utf-8` error responses with `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, fixed safe detail strings, and zero secret-presence oracles.
- **Write-only admin secrets & linear `O(N)` fail-closed secret redactor:** Stored API and webhook secrets are never echoed back in clear HTML or logs.

## Installation

1. Copy this directory into `wp-content/plugins/gravityforms-paymos/`.
2. Activate **Paymos Payments for Gravity Forms** in WordPress.
3. Navigate to **Forms -> Settings -> Paymos** and configure:
   - **Payment API Key:** `pk_live_*` (Production) or `pk_test_*` (Sandbox)
   - **API Signing Secret:** `sk_live_*` or `sk_test_*` matching your API key environment
   - **Project ID:** `prj_*`
   - **Webhook Secret:** `whsec_*` (plus optional **Previous Webhook Secret** during rotation)
   - **Webhook Replay Tolerance:** `0..86400` seconds (default `300`)
4. In `https://app.paymos.io`, point your project webhook URL to:
   - `https://your-site.example/?callback=gravityforms-paymos`, or
   - `https://your-site.example/wp-json/paymos-gf/v1/webhook`
5. Add a Paymos feed under **Form Settings -> Paymos** on any form with Product/Total fields.

## Development & Testing

Run the zero-dependency standalone test suite (includes all 20 conformance vectors from the Paymos SDK contract, linear-time redactor checks, Gravity Forms add-on flow tests, and live IPv4 + IPv6 loopback HTTP tests):

```bash
php tests/run_tests.php
```

Or run with Composer / PHPUnit:

```bash
composer install
vendor/bin/phpunit
```

## Links

- [Paymos Overview](https://paymos.io/docs/overview)
- [Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Testing in Sandbox](https://paymos.io/docs/testing)
- [Pricing](https://paymos.io/pricing)
- [Terms](https://paymos.io/terms) & [Privacy Policy](https://paymos.io/privacy)

## License

GNU General Public License v2.0 or later ([LICENSE](LICENSE)).

Maintained by Alex Volkov (`alex@paymos.io`) at **Paymos Labs** (`support@paymos.io`).
