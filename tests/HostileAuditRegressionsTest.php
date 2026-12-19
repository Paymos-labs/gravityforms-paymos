<?php

/**
 * Dedicated Regression Test Suite covering ALL 19 Round-1 Independent Hostile Audit findings:
 * C-1..C-3, H-1..H-9, M-1..M-5, L-1..L-2.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class HostileAuditRegressionsTest extends TestCase
{
    private GF_Paymos_AddOn $addon;

    protected function setUp(): void
    {
        GF_Paymos_Test_State::reset();
        GF_Paymos_AddOn::reset_instance();
        $this->addon = GF_Paymos_AddOn::get_instance();
        $this->addon->set_clock(static fn(): int => 1700000000);
        $this->addon->set_dedup_store(new Paymos_GF_Event_Dedup_Store(true));
    }

    private function seedDefaultSettings(string $whSecret = 'whsec_audit_primary'): void
    {
        $this->addon->update_plugin_settings([
            'api_key'                   => 'pk_test_audit',
            'api_secret'                => 'sk_test_audit_sec',
            'project_id'                => 'prj_audit_1',
            'webhook_secret'            => $whSecret,
            'webhook_tolerance_seconds' => 300,
        ]);
    }

    private function seedBoundEntry(int $entryId, int $formId, string $invoiceId, string $amount = '25.00', string $currency = 'USD', string $isTest = '1'): void
    {
        GF_Paymos_Test_State::$entries[$entryId] = [
            'id'             => $entryId,
            'form_id'        => $formId,
            'currency'       => $currency,
            'payment_status' => 'Processing',
            'payment_amount' => (float) $amount,
        ];
        gform_update_meta($entryId, GF_Paymos_AddOn::META_INVOICE_ID, $invoiceId);
        gform_update_meta($entryId, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, "gf-{$formId}-{$entryId}");
        gform_update_meta($entryId, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_audit_1');
        gform_update_meta($entryId, GF_Paymos_AddOn::META_AMOUNT, $amount);
        gform_update_meta($entryId, GF_Paymos_AddOn::META_CURRENCY, $currency);
        gform_update_meta($entryId, GF_Paymos_AddOn::META_IS_TEST, $isTest);
        add_option(GF_Paymos_AddOn::invoiceMapOptionKey($invoiceId), $entryId, '', false);
    }

    /**
     * [CRITICAL C-1] Atomic per-event add_option dedup, atomic per-entry lock, and per-invoice option map.
     */
    public function testC1AtomicPerEventDedupPerEntryLockAndPerInvoiceMapping(): void
    {
        $store = new Paymos_GF_Event_Dedup_Store(true);
        $evtId = 'evt_atomic_race_1';
        $optKey = Paymos_GF_Event_Dedup_Store::eventOptionKey($evtId);

        // First acquire inserts per-event option atomically; second returns false immediately
        self::assertTrue($store->acquire($evtId, 1700000000));
        self::assertArrayHasKey($optKey, GF_Paymos_Test_State::$options);
        self::assertFalse($store->acquire($evtId, 1700000005));

        // Expired TTL slot is atomically reclaimed cleanly
        $afterTtl = 1700000000 + Paymos_GF_Event_Dedup_Store::TTL_SECONDS + 10;
        self::assertTrue($store->acquire($evtId, $afterTtl));
        self::assertFalse($store->acquire($evtId, $afterTtl + 1));

        // Release deletes per-event option
        $store->release($evtId);
        self::assertArrayNotHasKey($optKey, GF_Paymos_Test_State::$options);

        // Per-entry lock contention returns 503 AND releases event dedup lock so retry succeeds
        $this->seedDefaultSettings();
        $this->seedBoundEntry(501, 3, 'inv_lock_501');

        $body = json_encode([
            'event_id'    => 'evt_lock_test_501',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_lock_501',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-3-501', 'amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $body);
        $headers = ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig];

        // Pre-hold non-expired lock on entry 501
        $lockKey = GF_Paymos_AddOn::entryLockOptionKey(501);
        add_option($lockKey, 1700000025, '', false);

        $busyRes = $this->addon->process_webhook_http_request('POST', $body, $headers, 1700000000);
        self::assertSame(503, $busyRes['status']);
        self::assertSame('application/problem+json; charset=utf-8', $busyRes['headers']['Content-Type']);
        self::assertSame('Processing', GF_Paymos_Test_State::$entries[501]['payment_status']);
        // Dedup key was released on lock contention
        self::assertArrayNotHasKey(Paymos_GF_Event_Dedup_Store::eventOptionKey('evt_lock_test_501'), GF_Paymos_Test_State::$options);

        // Stale expired lock is reclaimed automatically and completes payment, then releases lock in finally
        delete_option($lockKey);
        add_option($lockKey, 1699999900, '', false);
        $okRes = $this->addon->process_webhook_http_request('POST', $body, $headers, 1700000000);
        self::assertSame(200, $okRes['status']);
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[501]['payment_status']);
        self::assertArrayNotHasKey($lockKey, GF_Paymos_Test_State::$options);

        // Per-invoice mapping uses isolated option keys (no shared array overwrite)
        $invAKey = GF_Paymos_AddOn::invoiceMapOptionKey('inv_race_a');
        $invBKey = GF_Paymos_AddOn::invoiceMapOptionKey('inv_race_b');
        self::assertNotSame($invAKey, $invBKey);
    }

    /**
     * [CRITICAL C-2] Strictly fail-closed invoice.* webhook binding (is_test, project_id, status, amount, currency).
     */
    public function testC2FailClosedInvoiceWebhookBindingChecks(): void
    {
        $this->seedDefaultSettings();
        $this->seedBoundEntry(601, 4, 'inv_strict_601', '50.00', 'USD', '1');

        $baseData = [
            'invoice_id' => 'inv_strict_601',
            'project_id' => 'prj_audit_1',
            'status'     => 'paid',
            'is_test'    => true,
            'order'      => ['external_id' => 'gf-4-601', 'amount' => '50.00', 'currency' => 'USD'],
        ];

        $badCases = [
            'missing_is_test'        => array_diff_key($baseData, ['is_test' => true]),
            'non_bool_is_test'       => array_merge($baseData, ['is_test' => 'true']),
            'mismatched_is_test'     => array_merge($baseData, ['is_test' => false]),
            'missing_project_id'     => array_diff_key($baseData, ['project_id' => true]),
            'wrong_project_id'       => array_merge($baseData, ['project_id' => 'prj_other_9']),
            'missing_status'         => array_diff_key($baseData, ['status' => true]),
            'contradictory_status'   => array_merge($baseData, ['status' => 'expired']),
            'missing_order_on_paid'  => array_diff_key($baseData, ['order' => true]),
            'missing_order_amount'   => array_merge($baseData, ['order' => ['external_id' => 'gf-4-601', 'currency' => 'USD']]),
            'non_string_amount'      => array_merge($baseData, ['order' => ['external_id' => 'gf-4-601', 'amount' => 50, 'currency' => 'USD']]),
            'missing_order_currency' => array_merge($baseData, ['order' => ['external_id' => 'gf-4-601', 'amount' => '50.00']]),
            'wrong_currency'         => array_merge($baseData, ['order' => ['external_id' => 'gf-4-601', 'amount' => '50.00', 'currency' => 'EUR']]),
        ];

        $idx = 0;
        foreach ($badCases as $label => $mutatedData) {
            $idx++;
            $body = json_encode([
                'event_id'    => "evt_c2_{$idx}",
                'event_type'  => 'invoice.paid',
                'version'     => 1,
                'occurred_at' => 1700000000,
                'data'        => $mutatedData,
            ], JSON_THROW_ON_ERROR);
            $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $body);
            $res = $this->addon->process_webhook_http_request('POST', $body, [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
            ], 1700000000);
            self::assertSame(409, $res['status'], "Expected 409 rejection for C-2 case: {$label}");
            self::assertSame('Processing', GF_Paymos_Test_State::$entries[601]['payment_status']);
        }
    }

    /**
     * [CRITICAL C-3] get_plugin_settings() masks secrets unconditionally; mixed validation callbacks; key/secret parity; scalar tolerance.
     */
    public function testC3WriteOnlyGetPluginSettingsMixedCallbacksParityAndScalarTolerance(): void
    {
        $this->seedDefaultSettings('whsec_secret_never_leak');
        $this->addon->set_on_plugin_settings_page(false);

        // Even outside settings page (e.g. GF System Report / GF 2.7+ Settings API), get_plugin_settings() blanks secrets
        $publicSettings = $this->addon->get_plugin_settings();
        self::assertSame('pk_test_audit', $publicSettings['api_key']);
        self::assertSame('', $publicSettings['api_secret']);
        self::assertSame('', $publicSettings['webhook_secret']);
        self::assertSame('', $publicSettings['previous_webhook_secret']);

        // All 6 validation callbacks accept null and non-string values without TypeError
        $this->addon->clear_recorded_field_errors();
        $this->addon->validate_api_key_setting(['name' => 'api_key'], null);
        $this->addon->validate_api_secret_setting(['name' => 'api_secret'], null);
        $this->addon->validate_project_id_setting(['name' => 'project_id'], null);
        $this->addon->validate_webhook_secret_setting(['name' => 'webhook_secret'], null);
        $this->addon->validate_previous_webhook_secret_setting(['name' => 'previous_webhook_secret'], null);
        $this->addon->validate_tolerance_setting(['name' => 'webhook_tolerance_seconds'], null);
        $this->addon->validate_tolerance_setting(['name' => 'webhook_tolerance_seconds'], ['invalid']);
        $errs = $this->addon->get_recorded_field_errors();
        self::assertArrayHasKey('api_key', $errs);
        self::assertArrayHasKey('project_id', $errs);
        self::assertArrayHasKey('webhook_tolerance_seconds', $errs);

        // Switching api_key pk_test_* -> pk_live_* without updating api_secret sets a GF field error!
        $this->addon->clear_recorded_field_errors();
        $this->addon->set_posted_settings([
            'api_key'    => 'pk_live_switched',
            'api_secret' => '',
        ]);
        $this->addon->validate_api_key_setting(['name' => 'api_key'], 'pk_live_switched');
        $this->addon->validate_api_secret_setting(['name' => 'api_secret'], '');
        $parityErrs = $this->addon->get_recorded_field_errors();
        self::assertArrayHasKey('api_key', $parityErrs);
        self::assertArrayHasKey('api_secret', $parityErrs);

        // Non-scalar webhook_tolerance_seconds guarded cleanly
        $badTol = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                   => 'pk_test_audit',
            'api_secret'                => 'sk_test_audit_sec',
            'project_id'                => 'prj_audit_1',
            'webhook_tolerance_seconds' => ['300'],
        ]);
        self::assertFalse($badTol['valid']);
        self::assertArrayHasKey('webhook_tolerance_seconds', $badTol['errors']);
    }

    /**
     * [HIGH H-1] REST route POST-only, Content-Encoding rejection, streaming cap before get_body(), and CGI empty filter.
     */
    public function testH1RestPostOnlyContentEncodingRejectionBoundedStreamAndCgiEmptyFilter(): void
    {
        $this->addon->register_rest_routes();
        self::assertCount(1, GF_Paymos_Test_State::$restRoutes);
        self::assertSame('POST', GF_Paymos_Test_State::$restRoutes[0]['args']['methods']);

        $this->seedDefaultSettings();
        $this->seedBoundEntry(701, 2, 'inv_h1_701');

        $body = json_encode([
            'event_id'    => 'evt_h1_701',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_h1_701',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-2-701', 'amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $body);

        // Compressed / non-identity / duplicate Content-Encoding rejected 415 BEFORE body read
        foreach (['gzip', 'deflate', 'br', 'zstd', 'identity, gzip'] as $enc) {
            $req = new WP_REST_Request('POST', $body, [
                'Content-Type'        => 'application/json',
                'Content-Encoding'    => $enc,
                'X-Webhook-Signature' => $sig,
            ]);
            $resp = $this->addon->handle_rest_webhook($req);
            self::assertSame(415, $resp->get_status(), "Expected 415 for Content-Encoding: {$enc}");
        }
        $dupEncReq = new WP_REST_Request('POST', $body, [
            'Content-Type'        => 'application/json',
            'Content-Encoding'    => ['identity', 'gzip'],
            'X-Webhook-Signature' => $sig,
        ]);
        self::assertSame(415, $this->addon->handle_rest_webhook($dupEncReq)->get_status());

        // Bounded raw stream > 1 MiB rejected 413 via rawBodyReader BEFORE touching $request->get_body()
        $this->addon->set_raw_body_reader(static fn(): string => str_repeat('X', Paymos_GF_Webhook::MAX_BODY_BYTES + 1));
        $smallReq = new WP_REST_Request('POST', $body, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ]);
        self::assertSame(413, $this->addon->handle_rest_webhook($smallReq)->get_status());
        $this->addon->set_raw_body_reader(null);

        // Nginx + PHP-FPM chunked POST with synthetic empty CGI CONTENT_LENGTH='' succeeds on BOTH collectRequestHeaders & handle_rest_webhook
        $cgiServer = [
            'CONTENT_LENGTH'           => '',
            'HTTP_CONTENT_LENGTH'      => '',
            'CONTENT_TYPE'             => '',
            'HTTP_TRANSFER_ENCODING'   => 'chunked',
            'HTTP_CONTENT_TYPE'        => 'application/json; charset=utf-8',
            'HTTP_X_WEBHOOK_SIGNATURE' => $sig,
        ];
        $cgiHeaders = Paymos_GF_Webhook::collectRequestHeaders($cgiServer, ['Content-Length' => '', 'Content-Type' => ''], 'fpm-fcgi');
        self::assertNull(Paymos_GF_Webhook::validateRequestFraming($cgiHeaders));
        self::assertTrue(Paymos_GF_Webhook::hasValidJsonContentType($cgiHeaders));

        $chunkedRestReq = new WP_REST_Request('POST', $body, [
            'Content-Length'      => '',
            'Transfer-Encoding'   => 'chunked',
            'Content-Type'        => 'application/json; charset=utf-8',
            'Content-Encoding'    => 'identity',
            'X-Webhook-Signature' => $sig,
        ]);
        $chunkedResp = $this->addon->handle_rest_webhook($chunkedRestReq, $cgiServer, 'fpm-fcgi');
        self::assertSame(200, $chunkedResp->get_status());
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[701]['payment_status']);
    }

    /**
     * [HIGH H-2] Compression bomb defense (decompress=false, Accept-Encoding: identity, 502 on compressed response) & cURL protocol lock.
     */
    public function testH2CompressionBombDefenseAndCurlProtocolLock(): void
    {
        $prodClient = new Paymos_GF_Client('pk_test_h2', 'sk_test_h2_sec', 'prj_h2');
        $wpArgs = $prodClient->buildWpRequestArgs('GET', ['Accept-Encoding' => 'identity'], '');
        self::assertFalse($wpArgs['decompress']);

        if (defined('CURLOPT_PROTOCOLS_STR')) {
            $httpsCurl = $prodClient->buildCurlOptions('GET', 'https://api.paymos.io/v1/time', [], '');
            self::assertSame('https', $httpsCurl[CURLOPT_PROTOCOLS_STR]);

            $loopClient = new Paymos_GF_Client(
                'pk_test_h2',
                'sk_test_h2_sec',
                'prj_h2',
                'http://127.0.0.1:9999',
                10,
                null,
                null,
                true
            );
            $httpCurl = $loopClient->buildCurlOptions('GET', 'http://127.0.0.1:9999/v1/time', [], '');
            self::assertSame('http', $httpCurl[CURLOPT_PROTOCOLS_STR]);
        }

        // Unsolicited gzip response rejected 502; request always sends Accept-Encoding: identity
        $capturedAcceptEnc = null;
        $compressedClient = new Paymos_GF_Client(
            'pk_test_h2',
            'sk_test_h2_sec',
            'prj_h2',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function (string $m, string $u, array $h) use (&$capturedAcceptEnc): array {
                $capturedAcceptEnc = $h['Accept-Encoding'] ?? null;

                return [
                    'status'  => 200,
                    'headers' => ['Content-Encoding' => 'gzip'],
                    'body'    => '{"server_time":1700000000}',
                ];
            }
        );

        $threw = false;
        try {
            $compressedClient->getTime();
        } catch (Paymos_GF_Api_Exception $e) {
            $threw = ($e->getHttpStatus() === 502 && $e->getErrorCode() === 'unsupported_content_encoding');
        }
        self::assertSame('identity', $capturedAcceptEnc);
        self::assertTrue($threw);
    }

    /**
     * [HIGH H-3 & H-4] Boundary-anchored key prefix check allows English IDs & rejects foreign credentials in paths.
     */
    public function testH3AndH4EnglishIdsAllowedAndForeignPathCredentialsRejected(): void
    {
        foreach (['inv_orders_live_1', 'inv_users_live_42', 'inv_desk_live_1', 'inv_work_test_1'] as $validId) {
            self::assertSame($validId, Paymos_GF_Validation::validatePrefixedInvoiceId($validId));
            self::assertTrue(Paymos_GF_Validation::isValidHostedCheckoutUrl('https://checkout.paymos.io/invoice/' . $validId));
            $signed = Paymos_GF_Signer::signRequest('pk_test_a', 'sk_test_b', 1700000000, 'GET', '/v1/invoices/' . $validId);
            self::assertArrayHasKey('Authorization', $signed['headers']);
        }

        foreach (['inv_pk_live_1', 'inv_sk_live_1', 'inv_whsec_1', 'inv_wgt_1'] as $badId) {
            self::assertFalse(Paymos_GF_Validation::isValidHostedCheckoutUrl('https://checkout.paymos.io/invoice/' . $badId));
        }

        $foreignCred = 'sk_' . 'live_' . 'other1';
        foreach (['/v1/invoices/' . $foreignCred, '/v1/invoices/%73k_test_other1'] as $badPath) {
            $threw = false;
            try {
                Paymos_GF_Signer::signRequest('pk_test_a', 'sk_test_b', 1700000000, 'GET', $badPath);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected signer to reject foreign credential in path {$badPath}");
        }
    }

    /**
     * [HIGH H-5] createWithdrawal strict 5-field allowlist (rejects memo) and destination_address secret check.
     */
    public function testH5CreateWithdrawalStrictFiveFieldAllowlistAndSecretCheck(): void
    {
        $client = new Paymos_GF_Client(
            'rk_test_wdr',
            'sk_test_wdr_sec',
            '',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static fn(): array => ['status' => 201, 'body' => '{"withdrawal_id":"wdr_1","status":"created"}']
        );

        $memoThrew = false;
        try {
            $client->createWithdrawal([
                'destination_address' => 'TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf',
                'network'             => 'TRC20',
                'currency'            => 'USDT',
                'amount'              => '10.00',
                'external_order_id'   => 'wdr-order-1',
                'memo'                => '12345',
            ]);
        } catch (InvalidArgumentException) {
            $memoThrew = true;
        }
        self::assertTrue($memoThrew);

        $secretAddrThrew = false;
        try {
            $client->createWithdrawal([
                'destination_address' => 'sk_test_secret_in_addr',
                'network'             => 'TRC20',
                'currency'            => 'USDT',
                'amount'              => '10.00',
                'external_order_id'   => 'wdr-order-2',
            ]);
        } catch (InvalidArgumentException) {
            $secretAddrThrew = true;
        }
        self::assertTrue($secretAddrThrew);

        $ok = $client->createWithdrawal([
            'destination_address' => 'TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf',
            'network'             => 'TRC20',
            'currency'            => 'USDT',
            'amount'              => '10.00',
            'external_order_id'   => 'wdr-order-3',
        ]);
        self::assertSame('wdr_1', $ok['withdrawal_id']);
    }

    /**
     * [HIGH H-6, H-7, H-8, H-9 & MEDIUM M-4] Redactor hardening regressions.
     */
    public function testH6ThroughH9AndM4RedactorHardeningRegressions(): void
    {
        // H-6: Post-redaction scrubControlChars secret reassembly defeated
        self::assertSame('[REDACTED]', Paymos_GF_Redactor::sanitizeForDisplay("sk_test_\x1B[31msecret123456"));
        self::assertSame('[REDACTED]', Paymos_GF_Redactor::sanitizeForDisplay("sk_\x00test_secret123456"));
        $splitBearer = 'Bear' . "\x7F" . 'er eyJhbGciOiJIUzI1NiJ9.payload.sig';
        self::assertStringNotContainsString('eyJhbGciOiJIUzI1NiJ9', Paymos_GF_Redactor::sanitizeForDisplay($splitBearer));
        self::assertSame('[REDACTED]', Paymos_GF_Redactor::sanitizeForDisplay("sk_\xFFtest_secret123456"));

        $pdWithNul = Paymos_GF_Problem_Details::fromUpstream(
            400,
            '{"status":400,"code":"validation","detail":"bad","errors":[{"code":"inv","field":"x","message":"Leaked sk_\u0000test_secret999"}]}'
        );
        self::assertStringNotContainsString('secret999', $pdWithNul->toJson());

        // H-7: Colon separator across all 4 auth schemes while preserving prose & JSON key
        self::assertSame('Token: [REDACTED]', Paymos_GF_Redactor::redactSecrets('Token: my_secret_tok_99'));
        self::assertSame('Basic: [REDACTED]', Paymos_GF_Redactor::redactSecrets('Basic: dXNlcjpwYXNz'));
        $bearerColon = 'Bear' . 'er: eyJhbGciOiJIUzI1NiJ9.payload.sig';
        self::assertStringNotContainsString('eyJhbGciOiJIUzI1NiJ9', Paymos_GF_Redactor::redactSecrets($bearerColon));
        self::assertStringNotContainsString('dXNlcjpwYXNz', Paymos_GF_Redactor::redactSecrets('Token:Basic dXNlcjpwYXNz'));
        self::assertSame('Token: expired', Paymos_GF_Redactor::redactSecrets('Token: expired'));
        self::assertSame('Basic: authentication', Paymos_GF_Redactor::redactSecrets('Basic: authentication'));
        self::assertSame('{"token": "value"}', Paymos_GF_Redactor::redactSecrets('{"token": "value"}'));

        // H-8: Trailing-dot stripping across ellipsis and JSON delimiters
        self::assertSame('Basic [REDACTED]...', Paymos_GF_Redactor::redactSecrets('Basic dXNlcjpwYXNz...'));
        self::assertSame('Basic [REDACTED]..', Paymos_GF_Redactor::redactSecrets('Basic dXNlcjpwYXNz..'));
        self::assertSame('{"err":"Basic [REDACTED]."}', Paymos_GF_Redactor::redactSecrets('{"err":"Basic dXNlcjpwYXNz."}'));
        self::assertSame('{"err":"Basic [REDACTED]..."}', Paymos_GF_Redactor::redactSecrets('{"err":"Basic dXNlcjpwYXNz..."}'));

        // H-9: 8-hex \UXXXXXXXX decoded before 4-hex + double-escaped \\U + unconditional >=64-hex v1=
        self::assertStringNotContainsString(
            'eighthex',
            Paymos_GF_Redactor::redactSecrets('val=\U00000073\U0000006b_test_eighthex')
        );
        self::assertStringNotContainsString(
            'dblhex',
            Paymos_GF_Redactor::redactSecrets('val=\\\\U00000073\\\\U0000006b_test_dblhex')
        );
        self::assertSame('out=\U00110000', Paymos_GF_Redactor::redactSecrets('out=\U00110000'));
        $hex64 = str_repeat('a1', 32);
        self::assertStringNotContainsString($hex64, Paymos_GF_Redactor::redactSecrets("v1={$hex64}z"));

        // M-4: HTML attribute quote and escaped JSON quote after Basic realm=
        self::assertStringNotContainsString('realm=', Paymos_GF_Redactor::redactSecrets('<div auth="Basic realm=">'));
        self::assertStringNotContainsString('realm=', Paymos_GF_Redactor::redactSecrets('{\"Auth\":\"Basic realm=\"}'));
    }

    /**
     * [MEDIUM M-1, M-2, M-5] Empty entry currency JPY fallback, payment_url invoice_id match,
     * UTF-16 client_id truncation, non-string project_id/payment_url rejection, updated entry in hook.
     */
    public function testM1M2AndM5CheckoutAndClientRegressions(): void
    {
        $this->seedDefaultSettings();
        GF_Paymos_Test_State::$currency = 'JPY';

        $capturedPayload = null;
        $returnMismatchedUrl = false;
        $client = new Paymos_GF_Client(
            'pk_test_audit',
            'sk_test_audit_sec',
            'prj_audit_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function (string $m, string $u, array $h, string $body) use (&$capturedPayload, &$returnMismatchedUrl): array {
                $capturedPayload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
                $payUrl = $returnMismatchedUrl
                    ? 'https://checkout.paymos.io/invoice/inv_different_999'
                    : 'https://checkout.paymos.io/invoice/inv_jpy_801';

                return [
                    'status' => 201,
                    'body'   => json_encode([
                        'invoice_id'  => 'inv_jpy_801',
                        'project_id'  => 'prj_audit_1',
                        'status'      => 'awaiting_client',
                        'is_test'     => true,
                        'payment_url' => $payUrl,
                    ], JSON_THROW_ON_ERROR),
                ];
            }
        );
        $this->addon->set_client_override($client);

        // M-1 + M-2: Empty entry['currency'] falls back to GFCommon::get_currency() ('JPY'),
        // and 150 emoji (300 UTF-16 units) in client_id cleanly truncate to 100 emoji (200 UTF-16 units)
        $emoji150 = str_repeat("\xF0\x9F\x9A\x80", 150);
        $entry = [
            'id'             => 801,
            'form_id'        => 9,
            'currency'       => '',
            'payment_status' => 'Processing',
            '3'              => $emoji150,
        ];
        $url = $this->addon->redirect_url(
            ['meta' => ['client_id_field' => '3']],
            ['payment_amount' => '1500'],
            ['id' => 9],
            $entry
        );
        self::assertSame('https://checkout.paymos.io/invoice/inv_jpy_801', $url);
        self::assertSame('JPY', $capturedPayload['currency']);
        self::assertSame('1500', $capturedPayload['amount']);
        self::assertSame(200, Paymos_GF_Redactor::utf16Length($capturedPayload['client_id']));

        // M-1: Mismatched payment_url invoice_id rejected fail-closed in client & redirect_url
        $returnMismatchedUrl = true;
        self::assertSame(
            '',
            $this->addon->redirect_url(['meta' => []], ['payment_amount' => '1500'], ['id' => 9], $entry)
        );

        // M-5: Non-string project_id throws InvalidArgumentException (no silent fallback)
        $badProjInv = false;
        try {
            $client->buildInvoicePayload([
                'project_id'        => 12345,
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'ord-m5',
            ]);
        } catch (InvalidArgumentException) {
            $badProjInv = true;
        }
        self::assertTrue($badProjInv);

        $badProjChan = false;
        try {
            $client->createPaymentChannel(['project_id' => ['prj_1'], 'external_id' => 'cust-1']);
        } catch (InvalidArgumentException) {
            $badProjChan = true;
        }
        self::assertTrue($badProjChan);

        // M-5: Non-string payment_url on getInvoice() (where payment_url is optional) rejected 502
        $badUrlClient = new Paymos_GF_Client(
            'pk_test_audit',
            'sk_test_audit_sec',
            'prj_audit_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static fn(): array => ['status' => 200, 'body' => '{"invoice_id":"inv_1","payment_url":["https://evil.example"]}']
        );
        $nonStrUrlRejected = false;
        try {
            $badUrlClient->getInvoice('inv_1');
        } catch (Paymos_GF_Api_Exception $e) {
            $nonStrUrlRejected = ($e->getErrorCode() === 'untrusted_checkout_url');
        }
        self::assertTrue($nonStrUrlRejected);

        // M-5: do_action('gravityforms_paymos_webhook_event', ...) receives UPDATED entry ('Paid')
        GF_Paymos_Test_State::$dispatchedActions = [];
        $this->seedBoundEntry(802, 9, 'inv_hook_802');
        $paidBody = json_encode([
            'event_id'    => 'evt_hook_802',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_hook_802',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-9-802', 'amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $paidBody);
        $res = $this->addon->process_webhook_http_request('POST', $paidBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ], 1700000000);
        self::assertSame(200, $res['status']);
        self::assertCount(1, GF_Paymos_Test_State::$dispatchedActions);
        self::assertSame('Paid', GF_Paymos_Test_State::$dispatchedActions[0]['args'][1]['payment_status']);
    }

    /**
     * [MEDIUM M-3 & LOW L-1, L-2] Webhook NUL/untrimmed/depth-cap, HTTP-date Retry-After,
     * strict stored tolerance, overflowing order IDs, and required entry form_id.
     */
    public function testM3L1AndL2WebhookJsonToleranceAndRetryAfterRegressions(): void
    {
        // M-3: Embedded \u0000, raw NUL, untrimmed event_id/event_type, and deep nesting > 32
        $badPayloads = [
            '{"event_id":"evt_nul","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"note":"a\u0000b"}}',
            "{\"event_id\":\"evt_raw_nul\",\"event_type\":\"invoice.paid\",\"version\":1,\"occurred_at\":1700000000,\"data\":{\"a\":\"x\x00y\"}}",
            '{"event_id":" evt_space ","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
            '{"event_id":"evt_type_sp","event_type":" invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        ];
        foreach ($badPayloads as $badJson) {
            $threw = false;
            try {
                Paymos_GF_Webhook::decodeAndValidateEnvelope($badJson);
            } catch (RuntimeException $e) {
                $threw = ($e->getCode() === 400);
            }
            self::assertTrue($threw, 'Expected 400 envelope failure for malformed JSON');
        }
        self::assertTrue(Paymos_GF_Webhook::jsonHasDuplicateKeys(str_repeat('[', 40) . str_repeat(']', 40)));

        // L-1: RFC 9110 HTTP-date Retry-After parsing + executeStream() timed_out guard
        $now = strtotime('2026-10-21 07:28:00 UTC');
        self::assertSame(5000, Paymos_GF_Client::parseRetryAfterMs(['Retry-After' => 'Wed, 21 Oct 2026 07:28:05 GMT'], $now));
        self::assertSame(3000, Paymos_GF_Client::parseRetryAfterMs(['Retry-After' => '3'], $now));

        $streamMethod = new ReflectionMethod(Paymos_GF_Client::class, 'executeStream');
        $streamMethod->setAccessible(true);
        $slowServer = @stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
        if (is_resource($slowServer)) {
            $sockName = stream_socket_get_name($slowServer, false);
            $port = is_string($sockName) ? (int) substr($sockName, strrpos($sockName, ':') + 1) : 0;
            if ($port > 0) {
                $timeoutClient = new Paymos_GF_Client(
                    'pk_test_tmo',
                    'sk_test_tmo_sec',
                    'prj_tmo',
                    "http://127.0.0.1:{$port}",
                    1,
                    null,
                    null,
                    true,
                    0,
                    0,
                    null,
                    false
                );
                // Override private timeoutSeconds to 1s for fast deterministic stream timeout check
                $tmoProp = new ReflectionProperty(Paymos_GF_Client::class, 'timeoutSeconds');
                $tmoProp->setAccessible(true);
                $tmoProp->setValue($timeoutClient, 1);

                $timedOutThrown = false;
                try {
                    $streamMethod->invoke($timeoutClient, 'GET', "http://127.0.0.1:{$port}/v1/time", ['Accept-Encoding' => 'identity'], '');
                } catch (Paymos_GF_Api_Exception $e) {
                    $timedOutThrown = ($e->getErrorCode() === 'upstream_transport_error');
                } finally {
                    fclose($slowServer);
                }
                self::assertTrue($timedOutThrown, 'Expected executeStream to throw upstream_transport_error on socket timeout.');
            } else {
                fclose($slowServer);
            }
        }

        // L-2: Corrupted stored webhook_tolerance_seconds fails closed 401
        $this->seedDefaultSettings();
        $this->seedBoundEntry(901, 6, 'inv_l2_901');
        $rawOpts = get_option('gravityformsaddon_gravityforms-paymos_settings', []);
        $rawOpts['webhook_tolerance_seconds'] = '300.5';
        update_option('gravityformsaddon_gravityforms-paymos_settings', $rawOpts, false);

        $validBody = json_encode([
            'event_id'    => 'evt_l2_tol',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_l2_901',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-6-901', 'amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $validBody);
        $tolRes = $this->addon->process_webhook_http_request('POST', $validBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ], 1700000000);
        self::assertSame(401, $tolRes['status']);

        // Restore valid tolerance and verify overflowing external_order_id + missing entry form_id reject 409
        $rawOpts['webhook_tolerance_seconds'] = 300;
        update_option('gravityformsaddon_gravityforms-paymos_settings', $rawOpts, false);

        $overflowBody = json_encode([
            'event_id'    => 'evt_l2_ovf',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_l2_901',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-99999999999999999999999999-901', 'amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $ovfSig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $overflowBody);
        $ovfRes = $this->addon->process_webhook_http_request('POST', $overflowBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $ovfSig,
        ], 1700000000);
        self::assertSame(409, $ovfRes['status']);

        // Missing entry form_id MUST fail closed 409 when external_order_id specifies form_id
        unset(GF_Paymos_Test_State::$entries[901]['form_id']);
        $noFormRes = $this->addon->process_webhook_http_request('POST', $validBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ], 1700000000);
        self::assertSame(409, $noFormRes['status']);
    }

    /**
     * [HIGH-R2-1] WordPress + MySQL LONGTEXT scalar string round-tripping in dedup expiry reclaim,
     * per-entry lock expiry reclaim (array + legacy scalar string), and lookup_entry_id_by_invoice().
     */
    public function testHighR21MysqlLongtextStringRoundTripAcrossOptions(): void
    {
        // Strict parsePositiveOptionInt validation
        self::assertSame(101, Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt(101));
        self::assertSame(101, Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt('101'));
        self::assertSame(1700000030, Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt('1700000030'));
        foreach ([0, -1, '0', '-5', '0101', ' 101 ', '101.0', 101.5, true, false, null, ['101'], '99999999999999999999'] as $bad) {
            self::assertNull(Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt($bad));
        }

        // 1. Dedup store: add_option stores scalar int as MySQL string; verify string stored & expiry reclaim works
        $store = new Paymos_GF_Event_Dedup_Store(true);
        $evtKey = Paymos_GF_Event_Dedup_Store::eventOptionKey('evt_mysql_str_1');
        self::assertTrue($store->acquire('evt_mysql_str_1', 1700000000));
        self::assertTrue(is_string(get_option($evtKey)), 'Stub must return MySQL LONGTEXT string for scalar int option.');
        self::assertFalse($store->acquire('evt_mysql_str_1', 1700000010));
        $expiredNow = 1700000000 + Paymos_GF_Event_Dedup_Store::TTL_SECONDS + 5;
        self::assertTrue($store->acquire('evt_mysql_str_1', $expiredNow));
        self::assertFalse($store->acquire('evt_mysql_str_1', $expiredNow + 1));

        // 2. Legacy scalar string lock expiry reclaim + array lock expiry reclaim
        $lockKey = GF_Paymos_AddOn::entryLockOptionKey(950);
        add_option($lockKey, '1699999900', '', false); // Legacy MySQL string expired timestamp
        $tok = $this->addon->acquire_entry_lock(950, 1700000000);
        self::assertNotNull($tok);
        self::assertNotSame('', $tok);
        $this->addon->release_entry_lock(950, (string) $tok);
        self::assertFalse(get_option($lockKey, false));

        // 3. Invoice-to-entry lookup works when webhook omits external_order_id and wp_options returns "951" string
        $this->seedDefaultSettings();
        $this->seedBoundEntry(951, 8, 'inv_mysql_951');
        $invKey = GF_Paymos_AddOn::invoiceMapOptionKey('inv_mysql_951');
        self::assertSame('951', get_option($invKey));

        $bodyNoExternalId = json_encode([
            'event_id'    => 'evt_mysql_lookup_951',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_mysql_951',
                'project_id' => 'prj_audit_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['amount' => '25.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader('whsec_audit_primary', 1700000000, $bodyNoExternalId);
        $res = $this->addon->process_webhook_http_request('POST', $bodyNoExternalId, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ], 1700000000);
        self::assertSame(200, $res['status']);
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[951]['payment_status']);
    }

    /**
     * [MEDIUM-R2-1] Per-acquisition owner token on entry lock prevents a stalled Worker A's finally
     * block from deleting Worker B's reclaimed live lock.
     */
    public function testMediumR21StalledWorkerCannotReleaseReclaimedLiveLock(): void
    {
        $entryId = 960;
        $lockKey = GF_Paymos_AddOn::entryLockOptionKey($entryId);

        // Worker A acquires lock at t=1700000000 (expires at 1700000030)
        $tokenA = $this->addon->acquire_entry_lock($entryId, 1700000000);
        self::assertNotNull($tokenA);
        self::assertSame(32, strlen((string) $tokenA));

        // Concurrent Worker B fails to acquire while Worker A's lock is active
        self::assertNull($this->addon->acquire_entry_lock($entryId, 1700000010));

        // Worker A stalls past TTL; Worker B reclaims the expired lock at t=1700000035
        $tokenB = $this->addon->acquire_entry_lock($entryId, 1700000035);
        self::assertNotNull($tokenB);
        self::assertNotSame($tokenA, $tokenB);

        // Stalled Worker A wakes up and runs its finally block with $tokenA -> MUST NOT delete Worker B's lock!
        $this->addon->release_entry_lock($entryId, (string) $tokenA);
        $storedAfterA = get_option($lockKey, false);
        self::assertTrue(is_array($storedAfterA));
        self::assertSame($tokenB, $storedAfterA['token']);
        // Worker C STILL sees Worker B's active lock and cannot enter
        self::assertNull($this->addon->acquire_entry_lock($entryId, 1700000040));

        // Worker B finishes and releases with $tokenB -> lock cleanly deleted!
        $this->addon->release_entry_lock($entryId, (string) $tokenB);
        self::assertFalse(get_option($lockKey, false));
    }
}
