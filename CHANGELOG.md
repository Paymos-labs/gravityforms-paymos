# Changelog

All notable changes to **Paymos Payments for Gravity Forms** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.1] - 2026-12-29

- fix(plugins): bump Woo 11.4 / GF WP 7.2 compatibility, wire LearnPress 20/20 tests and CI, fix a2a homepage

### Changed
- Declared WordPress 7.2 compatibility (`Tested up to: 7.2`) in `readme.txt`.

## [1.0.0] - 2026-12-19

### Added
- Zero-dependency PHP 8.1–8.4 WordPress / Gravity Forms payment add-on (`GF_Paymos_AddOn` extending `GFPaymentAddOn`) with graceful no-op when Gravity Forms is inactive.
- Canonical catalog (`Paymos_GF_Catalog`) covering 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp) separate from gold-backed `XAUT` (6dp), 13 mainnet deposit networks vs 11 withdrawal/channel networks (`NEAR` and `SUI` deposit-only), 45 ISO 4217 fiats (0/2/3dp), 9 `InvoiceStatus` values, and 18 webhook events.
- Strictly linear `O(N)` fail-closed secret redactor (`Paymos_GF_Redactor`) with 6-pass bounded shadow decoding, Pass-0 blinding defeat, `O(1)` length-bounded RFC 9110 `CHALLENGE_PARAM_NAMES` allowlist, watermark caching, quoted/adjacent scheme scanning, and UTF-8 safe truncation.
- Strict origin, Hosted Checkout URL (`checkout.paymos.io` / `pay.paymos.io`), and 6-pass API path validator (`Paymos_GF_Validation`) rejecting matrix parameters (`;`, `%3B`, `%253B`) and traversal.
- Canonical HMAC-SHA256 request signer (`Paymos_GF_Signer`) with empty-body hash `""`, RFC 3986 encode-before-sort query canonicalization, and 6-pass route-vs-role/environment validation.
- Fail-closed `X-Webhook-Signature` verifier (`Paymos_GF_Webhook`) with constant-time rotated secrets, `0..86400s` replay tolerance (allowing `0`), 1 MiB streaming body cap, RFC 9112 framing checks, duplicate JSON key rejection, and zero secret-presence oracles.
- Merchant API v1 client (`Paymos_GF_Client`) supporting WordPress `wp_remote_request`, cURL, and native PHP streams with strict TLS 1.2+, zero redirects, 1 MiB response cap, 8-field `POST /v1/invoices` allowlist, `inv_*` enforcement, strict `GET /v1/balances` array validation, and 2-field `POST /v1/payment-channels` allowlist.
- Full test suite pinning all 20 conformance vectors, redactor adversarial inputs, webhook RFC 9457 handling, Gravity Forms checkout/webhook flows, and live IPv4 + IPv6 loopback HTTP transport tests.
