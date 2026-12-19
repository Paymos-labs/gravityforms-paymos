=== Paymos Payments for Gravity Forms ===
Contributors: paymos
Tags: gravity forms, payments, stablecoins, usdt, usdc
Requires at least: 6.2
Tested up to: 6.8
Requires PHP: 8.1
Stable tag: 1.0.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Accept USDT, USDC, USD1, DAI, and gold-backed XAUT in Gravity Forms via Paymos Hosted Checkout and HMAC-SHA256 webhooks.

== Description ==

Paymos Payments for Gravity Forms extends the Gravity Forms Payment Add-On Framework (`GFPaymentAddOn`) so your WordPress forms can accept crypto payments via Paymos Hosted Checkout (`https://checkout.paymos.io`) and reconcile entries automatically with verified `X-Webhook-Signature` webhooks.

= Supported Assets and Networks =

* **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places)
* **1 gold-backed asset:** `XAUT` (6 invoice decimal places; separate from stablecoins)
* **13 mainnet deposit networks:** `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON` (Polygon), `ARBITRUM` (Arbitrum), `OPTIMISM` (Optimism), `BASE` (Base), `TON` (TON), `AVAX` (Avalanche), `SOL` (Solana), `NEAR` (NEAR, deposit-only), `SUI` (Sui, deposit-only), `PLASMA` (Plasma)
* **11 mainnet withdrawal and Payment Channel networks:** all deposit networks except `NEAR` and `SUI` (which are deposit-only)
* **45 ISO 4217 fiat invoicing currencies:** including 0-decimal (`JPY`, `KRW`, `VND`, `CLP`), 3-decimal (`BHD`, `KWD`), and 39 two-decimal currencies

= Custody Model, Pricing, and Onboarding =

* **Custodial double-entry ledger:** Paymos is a custodial crypto payment processor with unified double-entry merchant balances per asset. No forced conversion, no cards, no fiat bank off-ramps, and no rolling reserves.
* **Transparent pricing:** **1.0%** standard incoming processing fee per settled transfer (configurable 0-100% payer pass-through), reduced down to **0.3%** on request for high-volume merchants; **0% Paymos withdrawal commission** (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
* **Self-serve onboarding:** Create an account and start in Sandbox (`pk_test_*`) or Production (`pk_live_*`) on the single shared API host `https://api.paymos.io` without KYC/KYB gating at sign-up.

= Security Highlights =

* Zero external PHP runtime dependencies (no Composer required on WordPress sites; requires PHP 8.1+).
* Canonical `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` + `X-Request-Timestamp` request signing with empty-body hash `""`.
* Strict API origin locking to `https://api.paymos.io` and strict Hosted Checkout URL allowlisting (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
* Constant-time `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) verification with dual-secret rotation (`webhook_secret` + optional `previous_webhook_secret`), configurable replay tolerance (`0..86400s`, default `300s`), 1 MiB streaming body cap, idempotent `event_id` deduplication, fail-closed `entry_id`/`invoice_id` binding, and RFC 9457 `application/problem+json; charset=utf-8` error envelopes with zero secret-presence oracles.
* Write-only secret settings fields: stored API and webhook secrets are never rendered back into admin HTML or logs.

== External services ==

This plugin connects your WordPress site to Paymos to create invoices, redirect form respondents to Hosted Checkout, and receive payment status webhooks:

* **Paymos Merchant API (`https://api.paymos.io`):** Receives signed `POST /v1/invoices` requests when a Gravity Forms payment feed is submitted, carrying `project_id`, `amount`, `currency`, `external_order_id`, and optional `network`, `customer_fee_percent`, `client_id`, and `products` line items. Both Production (`pk_live_*`) and Sandbox (`pk_test_*`) use `https://api.paymos.io`.
* **Paymos Hosted Checkout (`https://checkout.paymos.io` and `https://pay.paymos.io`):** Respondents are redirected over HTTPS to the verified `payment_url` returned by Paymos to choose a supported asset and network and complete payment.
* **Webhooks:** Paymos sends signed `POST` notifications with `X-Webhook-Signature` to your site's `?callback=gravityforms-paymos` or `/wp-json/paymos-gf/v1/webhook` endpoint so entries transition to `Paid` or `Failed` automatically.

Review the [Paymos Documentation](https://paymos.io/docs/overview), [Supported Currencies](https://paymos.io/docs/supported-currencies), [Webhook Verification Guide](https://paymos.io/docs/webhooks/verify), [Terms of Service](https://paymos.io/terms), and [Privacy Policy](https://paymos.io/privacy).

== Installation ==

1. Upload the `gravityforms-paymos` folder to `/wp-content/plugins/` (or upload the ZIP via **Plugins -> Add New -> Upload Plugin**).
2. Activate **Paymos Payments for Gravity Forms** in WordPress (requires Gravity Forms 2.7+ and PHP 8.1+).
3. Go to **Forms -> Settings -> Paymos** and enter your Payment API Key (`pk_live_*` or `pk_test_*`), API Signing Secret (`sk_live_*` or `sk_test_*`), Project ID (`prj_*`), and Webhook Secret (`whsec_*`).
4. In `https://app.paymos.io`, configure your project webhook URL to either `https://your-site.example/?callback=gravityforms-paymos` or `https://your-site.example/wp-json/paymos-gf/v1/webhook`.
5. Open any Gravity Form with Product/Total fields, go to **Settings -> Paymos**, and create a payment feed.

== Frequently Asked Questions ==

= Do I need Composer on my WordPress server? =

No. All runtime classes under `includes/` are zero-dependency PHP 8.1+ and are loaded directly by `gravityforms-paymos.php`.

= How do I switch between Sandbox and Production? =

Both Sandbox and Production use the single shared API host `https://api.paymos.io`. Enter a `pk_test_*` / `sk_test_*` pair for Sandbox testing or a `pk_live_*` / `sk_live_*` pair for Production.

= How do I rotate webhook secrets without downtime? =

Enter your new `whsec_*` secret in **Webhook Secret** and place your previous `whsec_*` secret in **Previous Webhook Secret**. The plugin checks every `(secret, v1)` pair in constant time. Once rotation finishes, check **Remove Previous Webhook Secret** and save.

= Where can I get support or report security issues? =

For general support contact `support@paymos.io` or open an issue at `https://github.com/Paymos-labs/gravityforms-paymos`. For security disclosures contact `security@paymos.io`.

== Changelog ==

= 1.0.0 =
* Initial public release for Gravity Forms 2.7+ and WordPress 6.2+ on PHP 8.1-8.4.
* Added Hosted Checkout redirect (`GFPaymentAddOn::redirect_url`) with strict 8-field `POST /v1/invoices` allowlist and `checkout.paymos.io` / `pay.paymos.io` URL allowlisting.
* Added dual-entrypoint webhook handler (`?callback=gravityforms-paymos` and `/wp-json/paymos-gf/v1/webhook`) with constant-time rotated `X-Webhook-Signature` verification, 1 MiB streaming body cap, idempotent deduplication, fail-closed `entry_id`/`invoice_id` binding, and RFC 9457 `ProblemDetails` error envelopes.
