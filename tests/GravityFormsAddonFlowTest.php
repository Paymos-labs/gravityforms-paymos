<?php

/**
 * Gravity Forms Payment Add-On Integration Tests:
 * - Graceful no-op when Gravity Forms is absent
 * - Write-only plugin settings never echo secrets in HTML or logs
 * - Hosted Checkout redirect_url flow + strict 8-field payload + entry meta binding
 * - Webhook callback (?callback=gravityforms-paymos) and REST route (/wp-json/paymos-gf/v1/webhook)
 * - Idempotent deduplication, rotated webhook secrets, fail-closed entry-invoice mismatch rejection
 * - Zero secret-presence oracles and zero exception-message leaks (RFC 9457 ProblemDetails)
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class GravityFormsAddonFlowTest extends TestCase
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

    public function testGracefulNoOpWhenGravityFormsIsAbsent(): void
    {
        $pluginFile = dirname(__DIR__) . '/gravityforms-paymos.php';
        $tmpScript = tempnam(sys_get_temp_dir(), 'paymos_gf_noop_');
        self::assertTrue(is_string($tmpScript));

        $code = "<?php\n"
            . "declare(strict_types=1);\n"
            . "define('ABSPATH', __DIR__ . '/');\n"
            . 'require ' . var_export($pluginFile, true) . ";\n"
            . "GF_Paymos_Bootstrap::load();\n"
            . "echo (gf_paymos() === null && !class_exists('GF_Paymos_AddOn')) ? 'OK_NOOP' : 'FAIL';\n";
        file_put_contents($tmpScript, $code);

        try {
            $descriptors = [
                0 => ['pipe', 'r'],
                1 => ['pipe', 'w'],
                2 => ['pipe', 'w'],
            ];
            $proc = proc_open([PHP_BINARY, $tmpScript], $descriptors, $pipes);
            self::assertTrue(is_resource($proc));
            fclose($pipes[0]);
            $stdout = stream_get_contents($pipes[1]);
            $stderr = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $rc = proc_close($proc);

            self::assertSame(0, $rc, 'Subprocess stderr: ' . (string) $stderr);
            self::assertSame('OK_NOOP', trim((string) $stdout));
        } finally {
            @unlink($tmpScript);
        }
    }

    public function testPluginSettingsWriteOnlySecretsNeverRenderedInClearHtml(): void
    {
        $apiSecret = 'sk_test_never_echo_me';
        $whSecret = 'whsec_primary_never_echo';
        $prevWhSecret = 'whsec_prev_never_echo';

        $prepared = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                   => 'pk_test_merchant1',
            'api_secret'                => $apiSecret,
            'project_id'                => 'prj_gf_demo',
            'webhook_secret'            => $whSecret,
            'previous_webhook_secret'   => $prevWhSecret,
            'webhook_tolerance_seconds' => '0',
        ]);

        self::assertTrue($prepared['valid']);
        self::assertSame(0, $prepared['settings']['webhook_tolerance_seconds']);
        $this->addon->update_plugin_settings($prepared['settings']);

        // Render-safe settings MUST blank all write-only secrets
        $forRender = $this->addon->get_settings_for_render();
        self::assertSame('', $forRender['api_secret']);
        self::assertSame('', $forRender['webhook_secret']);
        self::assertSame('', $forRender['previous_webhook_secret']);

        // Even get_current_settings() on plugin settings screen masks write-only secrets
        $this->addon->set_on_plugin_settings_page(true);
        $current = $this->addon->get_current_settings();
        self::assertTrue(is_array($current));
        self::assertSame('', $current['api_secret']);
        self::assertSame('', $current['webhook_secret']);
        self::assertSame('', $current['previous_webhook_secret']);

        // Field definitions themselves never contain stored secrets
        $fieldsJson = json_encode($this->addon->plugin_settings_fields(), JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString($apiSecret, $fieldsJson);
        self::assertStringNotContainsString($whSecret, $fieldsJson);
        self::assertStringNotContainsString($prevWhSecret, $fieldsJson);

        // Saving with blank password fields preserves stored secrets
        $reSaved = $this->addon->prepare_and_validate_plugin_settings(
            [
                'api_key'                   => 'pk_test_merchant1',
                'api_secret'                => '',
                'project_id'                => 'prj_gf_demo',
                'webhook_secret'            => '',
                'previous_webhook_secret'   => '',
                'webhook_tolerance_seconds' => '300',
            ],
            $prepared['settings']
        );
        self::assertTrue($reSaved['valid']);
        self::assertSame($apiSecret, $reSaved['settings']['api_secret']);
        self::assertSame($whSecret, $reSaved['settings']['webhook_secret']);
        self::assertSame($prevWhSecret, $reSaved['settings']['previous_webhook_secret']);

        // Rejects wgt_*, rk_*, and live/test mismatch
        $badWgt = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'    => 'wgt_public1',
            'api_secret' => 'sk_test_123',
            'project_id' => 'prj_1',
        ]);
        self::assertFalse($badWgt['valid']);
        self::assertArrayHasKey('api_key', $badWgt['errors']);

        $badPayout = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'    => 'rk_test_payout1',
            'api_secret' => 'sk_test_123',
            'project_id' => 'prj_1',
        ]);
        self::assertFalse($badPayout['valid']);
        self::assertArrayHasKey('api_key', $badPayout['errors']);

        $badMismatch = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'    => 'pk_live_abc',
            'api_secret' => 'sk_test_123',
            'project_id' => 'prj_1',
        ]);
        self::assertFalse($badMismatch['valid']);
        self::assertArrayHasKey('api_secret', $badMismatch['errors']);
    }

    public function testCheckoutRedirectWebhookSettlementIdempotencyAndFailureFlow(): void
    {
        $whPrimary = 'whsec_gf_primary_1';
        $whPrevious = 'whsec_gf_previous_0';
        $this->addon->update_plugin_settings([
            'api_key'                   => 'pk_test_gf',
            'api_secret'                => 'sk_test_gf_secret',
            'project_id'                => 'prj_gf_1',
            'webhook_secret'            => $whPrimary,
            'previous_webhook_secret'   => $whPrevious,
            'webhook_tolerance_seconds' => 300,
        ]);

        $capturedPayload = null;
        $getInvoiceQueues = [
            'inv_gf_42'      => [
                ['invoice_id' => 'inv_gf_42', 'project_id' => 'prj_gf_1', 'status' => 'paid', 'is_test' => true, 'order' => ['external_id' => 'gf-7-42', 'amount' => '49.50', 'currency' => 'USD']],
            ],
            'inv_gf_43'      => [
                ['invoice_id' => 'inv_gf_43', 'project_id' => 'prj_gf_1', 'status' => 'expired', 'is_test' => true, 'order' => ['external_id' => 'gf-7-43', 'amount' => '15.00', 'currency' => 'USD']],
            ],
            'inv_gf_term_44' => [
                ['invoice_id' => 'inv_gf_term_44', 'project_id' => 'prj_gf_1', 'status' => 'paid', 'is_test' => true, 'order' => ['external_id' => 'gf-7-44', 'amount' => '30.00', 'currency' => 'USD']],
                ['invoice_id' => 'inv_gf_term_44', 'project_id' => 'prj_gf_1', 'status' => 'expired', 'is_test' => true, 'order' => ['external_id' => 'gf-7-44', 'amount' => '30.00', 'currency' => 'USD']],
            ],
            'inv_gf_term_45' => [
                ['invoice_id' => 'inv_gf_term_45', 'project_id' => 'prj_gf_1', 'status' => 'paid', 'is_test' => true, 'order' => ['external_id' => 'gf-7-45', 'amount' => '30.00', 'currency' => 'USD']],
                ['invoice_id' => 'inv_gf_term_45', 'project_id' => 'prj_gf_1', 'status' => 'expired', 'is_test' => true, 'order' => ['external_id' => 'gf-7-45', 'amount' => '30.00', 'currency' => 'USD']],
            ],
        ];
        $client = new Paymos_GF_Client(
            'pk_test_gf',
            'sk_test_gf_secret',
            'prj_gf_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$capturedPayload, &$getInvoiceQueues): array {
                if ($method === 'GET' && preg_match('#/v1/invoices/([^/?]+)\z#', $url, $m) === 1) {
                    $invId = $m[1];
                    if (isset($getInvoiceQueues[$invId]) && $getInvoiceQueues[$invId] !== []) {
                        $next = array_shift($getInvoiceQueues[$invId]);

                        return ['status' => 200, 'body' => json_encode($next, JSON_THROW_ON_ERROR)];
                    }

                    return ['status' => 404, 'body' => '{"detail":"not found"}'];
                }

                $capturedPayload = json_decode($body, true, 32, JSON_THROW_ON_ERROR);

                return [
                    'status' => 201,
                    'body'   => json_encode([
                        'invoice_id'  => 'inv_gf_42',
                        'project_id'  => 'prj_gf_1',
                        'status'      => 'awaiting_client',
                        'is_test'     => true,
                        'payment_url' => 'https://checkout.paymos.io/invoice/inv_gf_42',
                    ], JSON_THROW_ON_ERROR),
                ];
            },
            static fn(): int => 1700000000
        );
        $this->addon->set_client_override($client);

        $entry = [
            'id'             => 42,
            'form_id'        => 7,
            'currency'       => 'USD',
            'payment_status' => 'Processing',
            'payment_amount' => 49.50,
            '3'              => 'buyer@example.com',
        ];
        GF_Paymos_Test_State::$entries[42] = $entry;

        $feed = [
            'meta' => [
                'customer_fee_percent' => '50',
                'client_id_field'      => '3',
            ],
        ];
        $submission = [
            'payment_amount' => '49.50',
            'email'          => 'buyer@example.com',
            'line_items'     => [
                [
                    'name'        => 'Annual Pass',
                    'description' => '12-month access',
                    'quantity'    => 1,
                    'unit_price'  => '49.50',
                ],
            ],
        ];

        // 1. Hosted Checkout redirect creates invoice and stores entry binding meta
        $redirect = $this->addon->redirect_url($feed, $submission, ['id' => 7], $entry);
        self::assertSame('https://checkout.paymos.io/invoice/inv_gf_42', $redirect);
        self::assertSame('inv_gf_42', gform_get_meta(42, GF_Paymos_AddOn::META_INVOICE_ID));
        self::assertSame('gf-7-42', gform_get_meta(42, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID));
        self::assertSame('prj_gf_1', $capturedPayload['project_id']);
        self::assertSame('49.50', $capturedPayload['amount']);
        self::assertSame('USD', $capturedPayload['currency']);
        self::assertSame('gf-7-42', $capturedPayload['external_order_id']);
        self::assertSame(50, $capturedPayload['customer_fee_percent']);
        self::assertSame('buyer@example.com', $capturedPayload['client_id']);
        self::assertCount(1, $capturedPayload['products']);

        // Verify all keys sent on wire belong to strict 8-field allowlist
        foreach (array_keys($capturedPayload) as $k) {
            self::assertContains($k, Paymos_GF_Catalog::INVOICE_CREATE_ALLOWED_FIELDS);
        }

        // 2. Deliver signed invoice.paid via REST route using rotated previous secret!
        $paidBody = json_encode([
            'event_id'    => 'evt_gf_paid_42',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_gf_42',
                'project_id' => 'prj_gf_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => [
                    'external_id' => 'gf-7-42',
                    'amount'      => '49.50',
                    'currency'    => 'USD',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $sigPrev = Paymos_GF_Webhook::buildSignatureHeader($whPrevious, 1700000000, $paidBody);

        $restReq = new WP_REST_Request('POST', $paidBody, [
            'Content-Type'        => 'application/json; charset=utf-8',
            'X-Webhook-Signature' => $sigPrev,
        ]);
        $restResp = $this->addon->handle_rest_webhook($restReq);
        self::assertInstanceOf(WP_REST_Response::class, $restResp);
        self::assertSame(200, $restResp->get_status());
        self::assertSame('nosniff', $restResp->get_headers()['X-Content-Type-Options']);
        self::assertSame('no-store', $restResp->get_headers()['Cache-Control']);
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[42]['payment_status']);
        self::assertCount(1, GF_Paymos_Test_State::$paymentActions);
        self::assertSame('complete_payment', GF_Paymos_Test_State::$paymentActions[0]['type']);

        // 3. Duplicate event_id delivery is idempotent (no second complete_payment)
        $dupResp = $this->addon->handle_rest_webhook($restReq);
        self::assertSame(200, $dupResp->get_status());
        self::assertTrue($dupResp->get_data()['duplicate']);
        self::assertCount(1, GF_Paymos_Test_State::$paymentActions);

        // 4. Separate entry transitions to Failed on invoice.expired
        GF_Paymos_Test_State::$entries[43] = [
            'id'             => 43,
            'form_id'        => 7,
            'currency'       => 'USD',
            'payment_status' => 'Processing',
            'payment_amount' => 15.00,
        ];
        gform_update_meta(43, GF_Paymos_AddOn::META_INVOICE_ID, 'inv_gf_43');
        gform_update_meta(43, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, 'gf-7-43');
        gform_update_meta(43, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
        gform_update_meta(43, GF_Paymos_AddOn::META_AMOUNT, '15.00');
        gform_update_meta(43, GF_Paymos_AddOn::META_CURRENCY, 'USD');
        gform_update_meta(43, GF_Paymos_AddOn::META_IS_TEST, '1');

        $expBody = json_encode([
            'event_id'    => 'evt_gf_exp_43',
            'event_type'  => 'invoice.expired',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_gf_43',
                'project_id' => 'prj_gf_1',
                'status'     => 'expired',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-7-43'],
            ],
        ], JSON_THROW_ON_ERROR);
        $sigPrimary = Paymos_GF_Webhook::buildSignatureHeader($whPrimary, 1700000000, $expBody);
        $expRes = $this->addon->process_webhook_http_request('POST', $expBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sigPrimary,
        ], 1700000000);
        self::assertSame(200, $expRes['status']);
        self::assertSame('Failed', GF_Paymos_Test_State::$entries[43]['payment_status']);

        // 5. D8-06: Terminal statuses Refunded and Voided are protected from complete_payment, fail_payment, and pending notes
        foreach (['Refunded', 'Voided'] as $idx => $terminalStatus) {
            $entryId = 44 + $idx;
            $invId = 'inv_gf_term_' . $entryId;
            GF_Paymos_Test_State::$entries[$entryId] = [
                'id'             => $entryId,
                'form_id'        => 7,
                'currency'       => 'USD',
                'payment_status' => $terminalStatus,
                'payment_amount' => 30.00,
            ];
            gform_update_meta($entryId, GF_Paymos_AddOn::META_INVOICE_ID, $invId);
            gform_update_meta($entryId, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, "gf-7-{$entryId}");
            gform_update_meta($entryId, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_AMOUNT, '30.00');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_CURRENCY, 'USD');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_IS_TEST, '1');

            $actionsBefore = count(GF_Paymos_Test_State::$paymentActions);
            $notesBefore = count(GF_Paymos_Test_State::$notes);

            foreach ([
                ['evt_term_paid_' . $entryId, 'invoice.paid', 'paid'],
                ['evt_term_exp_' . $entryId, 'invoice.expired', 'expired'],
                ['evt_term_conf_' . $entryId, 'invoice.confirming', 'confirming'],
            ] as [$evId, $evType, $evStatus]) {
                $evBody = json_encode([
                    'event_id'    => $evId,
                    'event_type'  => $evType,
                    'version'     => 1,
                    'occurred_at' => 1700000000,
                    'data'        => [
                        'invoice_id' => $invId,
                        'project_id' => 'prj_gf_1',
                        'status'     => $evStatus,
                        'is_test'    => true,
                        'order'      => ['external_id' => "gf-7-{$entryId}", 'amount' => '30.00', 'currency' => 'USD'],
                    ],
                ], JSON_THROW_ON_ERROR);
                $evSig = Paymos_GF_Webhook::buildSignatureHeader($whPrimary, 1700000000, $evBody);
                $evRes = $this->addon->process_webhook_http_request('POST', $evBody, [
                    'Content-Type'        => 'application/json',
                    'X-Webhook-Signature' => $evSig,
                ], 1700000000);
                self::assertSame(200, $evRes['status']);
            }

            self::assertSame($terminalStatus, GF_Paymos_Test_State::$entries[$entryId]['payment_status']);
            self::assertSame($actionsBefore, count(GF_Paymos_Test_State::$paymentActions), "No payment transition allowed on {$terminalStatus}");
            self::assertSame($notesBefore, count(GF_Paymos_Test_State::$notes), "No pending note allowed on {$terminalStatus}");
        }
    }

    public function testFailClosedEntryInvoiceMismatchRejection(): void
    {
        $whSecret = 'whsec_mismatch_test';
        $this->addon->update_plugin_settings([
            'api_key'                   => 'pk_test_gf',
            'api_secret'                => 'sk_test_gf_secret',
            'project_id'                => 'prj_gf_1',
            'webhook_secret'            => $whSecret,
            'webhook_tolerance_seconds' => 300,
        ]);

        GF_Paymos_Test_State::$entries[99] = [
            'id'             => 99,
            'form_id'        => 5,
            'currency'       => 'USD',
            'payment_status' => 'Processing',
            'payment_amount' => 100.00,
        ];
        gform_update_meta(99, GF_Paymos_AddOn::META_INVOICE_ID, 'inv_legit_99');
        gform_update_meta(99, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, 'gf-5-99');
        gform_update_meta(99, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
        gform_update_meta(99, GF_Paymos_AddOn::META_AMOUNT, '100.00');
        gform_update_meta(99, GF_Paymos_AddOn::META_CURRENCY, 'USD');
        gform_update_meta(99, GF_Paymos_AddOn::META_IS_TEST, '1');

        // Signed webhook claims entry 99 (gf-5-99) was paid by a DIFFERENT invoice inv_other_1 -> MUST FAIL 409!
        $mismatchBody = json_encode([
            'event_id'    => 'evt_mismatch_1',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_other_1',
                'project_id' => 'prj_gf_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => [
                    'external_id' => 'gf-5-99',
                    'amount'      => '100.00',
                    'currency'    => 'USD',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $sig = Paymos_GF_Webhook::buildSignatureHeader($whSecret, 1700000000, $mismatchBody);

        $res = $this->addon->process_webhook_http_request('POST', $mismatchBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $sig,
        ], 1700000000);

        self::assertSame(409, $res['status']);
        self::assertSame('application/problem+json; charset=utf-8', $res['headers']['Content-Type']);
        self::assertSame('nosniff', $res['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $res['headers']['Cache-Control']);
        self::assertSame('Processing', GF_Paymos_Test_State::$entries[99]['payment_status']);
        self::assertCount(0, GF_Paymos_Test_State::$paymentActions);

        // Amount mismatch on matching invoice_id MUST ALSO fail closed 409!
        $amtMismatchBody = json_encode([
            'event_id'    => 'evt_mismatch_amt',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_legit_99',
                'project_id' => 'prj_gf_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => [
                    'external_id' => 'gf-5-99',
                    'amount'      => '1.00',
                    'currency'    => 'USD',
                ],
            ],
        ], JSON_THROW_ON_ERROR);
        $amtSig = Paymos_GF_Webhook::buildSignatureHeader($whSecret, 1700000000, $amtMismatchBody);
        $amtRes = $this->addon->process_webhook_http_request('POST', $amtMismatchBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $amtSig,
        ], 1700000000);

        self::assertSame(409, $amtRes['status']);
        self::assertSame('Processing', GF_Paymos_Test_State::$entries[99]['payment_status']);
    }

    public function testZeroSecretPresenceOracleAndZeroExceptionMessageLeak(): void
    {
        $body = '{"event_id":"evt_oracle","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $validSig = Paymos_GF_Webhook::buildSignatureHeader('whsec_configured_1', 1700000000, $body);
        $badSig = Paymos_GF_Webhook::buildSignatureHeader('whsec_wrong_secret', 1700000000, $body);
        $oldSig = Paymos_GF_Webhook::buildSignatureHeader('whsec_configured_1', 1699990000, $body);
        $aliasHeader = 'X-' . 'Paymos-Signature';

        // Case A: webhook_secret UNCONFIGURED (empty)
        $this->addon->update_plugin_settings([
            'api_key'        => 'pk_test_gf',
            'api_secret'     => 'sk_test_gf_secret',
            'project_id'     => 'prj_gf_1',
            'webhook_secret' => '',
        ]);
        $unconfiguredRes = $this->addon->process_webhook_http_request('POST', $body, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $validSig,
        ], 1700000000);

        // Configure secret now
        $this->addon->update_plugin_settings([
            'api_key'                   => 'pk_test_gf',
            'api_secret'                => 'sk_test_gf_secret',
            'project_id'                => 'prj_gf_1',
            'webhook_secret'            => 'whsec_configured_1',
            'webhook_tolerance_seconds' => 300,
        ]);

        $missingHeaderRes = $this->addon->process_webhook_http_request('POST', $body, [
            'Content-Type' => 'application/json',
        ], 1700000000);

        $aliasHeaderRes = $this->addon->process_webhook_http_request('POST', $body, [
            'Content-Type' => 'application/json',
            $aliasHeader   => $validSig,
        ], 1700000000);

        $badHmacRes = $this->addon->process_webhook_http_request('POST', $body, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $badSig,
        ], 1700000000);

        $expiredTsRes = $this->addon->process_webhook_http_request('POST', $body, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $oldSig,
        ], 1700000000);

        // EVERY failure MUST return the EXACT same HTTP 401 RFC 9457 status, headers, and body (ZERO oracle!)
        foreach ([$missingHeaderRes, $aliasHeaderRes, $badHmacRes, $expiredTsRes] as $other) {
            self::assertSame(401, $other['status']);
            self::assertSame($unconfiguredRes['status'], $other['status']);
            self::assertSame($unconfiguredRes['headers'], $other['headers']);
            self::assertSame($unconfiguredRes['body'], $other['body']);
        }
        self::assertSame('application/problem+json; charset=utf-8', $unconfiguredRes['headers']['Content-Type']);
        self::assertSame('nosniff', $unconfiguredRes['headers']['X-Content-Type-Options']);
        self::assertSame('no-store', $unconfiguredRes['headers']['Cache-Control']);

        // Internal exception during complete_payment MUST NOT leak exception message & MUST release dedup lock
        $this->addon->set_client_override(new Paymos_GF_Client(
            'pk_test_gf',
            'sk_test_gf_secret',
            'prj_gf_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static fn(string $method, string $url): array => [
                'status' => 200,
                'body'   => json_encode([
                    'invoice_id' => 'inv_err_77',
                    'project_id' => 'prj_gf_1',
                    'status'     => 'paid',
                    'is_test'    => true,
                    'order'      => ['external_id' => 'gf-2-77', 'amount' => '20.00', 'currency' => 'USD'],
                ], JSON_THROW_ON_ERROR),
            ],
            static fn(): int => 1700000000,
            false,
            0
        ));
        GF_Paymos_Test_State::$entries[77] = [
            'id'             => 77,
            'form_id'        => 2,
            'currency'       => 'USD',
            'payment_status' => 'Processing',
            'payment_amount' => 20.00,
        ];
        gform_update_meta(77, GF_Paymos_AddOn::META_INVOICE_ID, 'inv_err_77');
        gform_update_meta(77, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, 'gf-2-77');
        gform_update_meta(77, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
        gform_update_meta(77, GF_Paymos_AddOn::META_AMOUNT, '20.00');
        gform_update_meta(77, GF_Paymos_AddOn::META_CURRENCY, 'USD');
        gform_update_meta(77, GF_Paymos_AddOn::META_IS_TEST, '1');

        $errBody = json_encode([
            'event_id'    => 'evt_retry_77',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_err_77',
                'project_id' => 'prj_gf_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-2-77', 'amount' => '20.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $errSig = Paymos_GF_Webhook::buildSignatureHeader('whsec_configured_1', 1700000000, $errBody);

        GF_Paymos_Test_State::$throwOnCompletePayment = true;
        $errRes = $this->addon->process_webhook_http_request('POST', $errBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $errSig,
        ], 1700000000);
        self::assertSame(500, $errRes['status']);
        self::assertSame('application/problem+json; charset=utf-8', $errRes['headers']['Content-Type']);
        self::assertStringNotContainsString('Simulated database error', $errRes['body']);
        self::assertStringNotContainsString('sk_test_leaked999', $errRes['body']);

        // Because dedup lock was released on 500, retrying the exact same event_id succeeds!
        GF_Paymos_Test_State::$throwOnCompletePayment = false;
        $retryRes = $this->addon->process_webhook_http_request('POST', $errBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $errSig,
        ], 1700000000);
        self::assertSame(200, $retryRes['status']);
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[77]['payment_status']);

        // Non-POST emits RFC 9457 405 + Allow: POST
        $emitted = null;
        $this->addon->set_http_emitter(static function (array $resp) use (&$emitted): void {
            $emitted = $resp;
        });
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_GET['callback'] = 'gravityforms-paymos';
        self::assertTrue($this->addon->is_callback_valid());
        $this->addon->callback();
        self::assertNotNull($emitted);
        self::assertSame(405, $emitted['status']);
        self::assertSame('POST', $emitted['headers']['Allow']);
        self::assertSame('application/problem+json; charset=utf-8', $emitted['headers']['Content-Type']);
    }

    public function testFailedAndCancelledEntriesCannotReopenOnPaidWebhookAndReverseVerifyTransient503FailsClosed(): void
    {
        $whSecret = 'whsec_gf_r5a704_secret';
        $this->addon->update_plugin_settings([
            'api_key'                   => 'pk_test_gf',
            'api_secret'                => 'sk_test_gf_secret',
            'project_id'                => 'prj_gf_1',
            'webhook_secret'            => $whSecret,
            'webhook_tolerance_seconds' => 300,
        ]);

        // 1. Both 'Failed' and 'Cancelled' terminal entries MUST NOT reopen on invoice.paid / invoice.paid_over;
        //    instead they preserve status and record an admin manual-review note.
        $cases = [
            [140, 'Failed', 'inv_gf_term_fail_140', 'invoice.paid', 'paid'],
            [141, 'Cancelled', 'inv_gf_term_canc_141', 'invoice.paid_over', 'paid_over'],
        ];

        $invoiceMap = [
            'inv_gf_term_fail_140' => ['invoice_id' => 'inv_gf_term_fail_140', 'project_id' => 'prj_gf_1', 'status' => 'paid', 'is_test' => true, 'order' => ['external_id' => 'gf-7-140', 'amount' => '35.00', 'currency' => 'USD']],
            'inv_gf_term_canc_141' => ['invoice_id' => 'inv_gf_term_canc_141', 'project_id' => 'prj_gf_1', 'status' => 'paid_over', 'is_test' => true, 'order' => ['external_id' => 'gf-7-141', 'amount' => '35.00', 'currency' => 'USD']],
        ];
        $this->addon->set_client_override(new Paymos_GF_Client(
            'pk_test_gf',
            'sk_test_gf_secret',
            'prj_gf_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function (string $method, string $url) use ($invoiceMap): array {
                foreach ($invoiceMap as $invId => $payload) {
                    if ($method === 'GET' && str_ends_with($url, '/v1/invoices/' . $invId)) {
                        return ['status' => 200, 'body' => json_encode($payload, JSON_THROW_ON_ERROR)];
                    }
                }

                return ['status' => 404, 'body' => '{"detail":"not found"}'];
            },
            static fn(): int => 1700000000,
            false,
            0
        ));

        foreach ($cases as [$entryId, $initialStatus, $invId, $eventType, $wireStatus]) {
            GF_Paymos_Test_State::$entries[$entryId] = [
                'id'             => $entryId,
                'form_id'        => 7,
                'currency'       => 'USD',
                'payment_status' => $initialStatus,
                'payment_amount' => 35.00,
            ];
            gform_update_meta($entryId, GF_Paymos_AddOn::META_INVOICE_ID, $invId);
            gform_update_meta($entryId, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, "gf-7-{$entryId}");
            gform_update_meta($entryId, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_AMOUNT, '35.00');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_CURRENCY, 'USD');
            gform_update_meta($entryId, GF_Paymos_AddOn::META_IS_TEST, '1');

            $actionsBefore = count(GF_Paymos_Test_State::$paymentActions);
            $notesBefore = count(GF_Paymos_Test_State::$notes);

            $body = json_encode([
                'event_id'    => 'evt_r5a704_' . $entryId,
                'event_type'  => $eventType,
                'version'     => 1,
                'occurred_at' => 1700000000,
                'data'        => [
                    'invoice_id' => $invId,
                    'project_id' => 'prj_gf_1',
                    'status'     => $wireStatus,
                    'is_test'    => true,
                    'order'      => ['external_id' => "gf-7-{$entryId}", 'amount' => '35.00', 'currency' => 'USD'],
                ],
            ], JSON_THROW_ON_ERROR);
            $sig = Paymos_GF_Webhook::buildSignatureHeader($whSecret, 1700000000, $body);
            $res = $this->addon->process_webhook_http_request('POST', $body, [
                'Content-Type'        => 'application/json',
                'X-Webhook-Signature' => $sig,
            ], 1700000000);

            self::assertSame(200, $res['status']);
            self::assertSame($initialStatus, GF_Paymos_Test_State::$entries[$entryId]['payment_status'], "Terminal {$initialStatus} entry must never reopen to Paid");
            self::assertSame($actionsBefore, count(GF_Paymos_Test_State::$paymentActions), "complete_payment() must not run for {$initialStatus} entry");
            self::assertSame($notesBefore + 1, count(GF_Paymos_Test_State::$notes), "Admin review note must be added for {$initialStatus} entry");
            $lastNote = end(GF_Paymos_Test_State::$notes);
            self::assertStringContainsString('manual review required', (string) ($lastNote['note'] ?? ''));
        }

        // 2. Transient 503 during reverse-verification fails closed 503, releases dedup, and retry succeeds
        GF_Paymos_Test_State::$entries[142] = [
            'id'             => 142,
            'form_id'        => 7,
            'currency'       => 'USD',
            'payment_status' => 'Processing',
            'payment_amount' => 40.00,
        ];
        gform_update_meta(142, GF_Paymos_AddOn::META_INVOICE_ID, 'inv_gf_flaky_142');
        gform_update_meta(142, GF_Paymos_AddOn::META_EXTERNAL_ORDER_ID, 'gf-7-142');
        gform_update_meta(142, GF_Paymos_AddOn::META_PROJECT_ID, 'prj_gf_1');
        gform_update_meta(142, GF_Paymos_AddOn::META_AMOUNT, '40.00');
        gform_update_meta(142, GF_Paymos_AddOn::META_CURRENCY, 'USD');
        gform_update_meta(142, GF_Paymos_AddOn::META_IS_TEST, '1');

        $attempts = 0;
        $this->addon->set_client_override(new Paymos_GF_Client(
            'pk_test_gf',
            'sk_test_gf_secret',
            'prj_gf_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function () use (&$attempts): array {
                $attempts++;
                if ($attempts === 1) {
                    return ['status' => 503, 'body' => '{"detail":"upstream temporarily unavailable"}'];
                }

                return [
                    'status' => 200,
                    'body'   => json_encode([
                        'invoice_id' => 'inv_gf_flaky_142',
                        'project_id' => 'prj_gf_1',
                        'status'     => 'paid',
                        'is_test'    => true,
                        'order'      => ['external_id' => 'gf-7-142', 'amount' => '40.00', 'currency' => 'USD'],
                    ], JSON_THROW_ON_ERROR),
                ];
            },
            static fn(): int => 1700000000,
            false,
            0
        ));

        $flakyBody = json_encode([
            'event_id'    => 'evt_r5a704_flaky_142',
            'event_type'  => 'invoice.paid',
            'version'     => 1,
            'occurred_at' => 1700000000,
            'data'        => [
                'invoice_id' => 'inv_gf_flaky_142',
                'project_id' => 'prj_gf_1',
                'status'     => 'paid',
                'is_test'    => true,
                'order'      => ['external_id' => 'gf-7-142', 'amount' => '40.00', 'currency' => 'USD'],
            ],
        ], JSON_THROW_ON_ERROR);
        $flakySig = Paymos_GF_Webhook::buildSignatureHeader($whSecret, 1700000000, $flakyBody);

        $firstTry = $this->addon->process_webhook_http_request('POST', $flakyBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $flakySig,
        ], 1700000000);
        self::assertSame(503, $firstTry['status'], 'Transient reverse-verify 503 must fail closed with HTTP 503');
        self::assertSame('Processing', GF_Paymos_Test_State::$entries[142]['payment_status']);

        $secondTry = $this->addon->process_webhook_http_request('POST', $flakyBody, [
            'Content-Type'        => 'application/json',
            'X-Webhook-Signature' => $flakySig,
        ], 1700000000);
        self::assertSame(200, $secondTry['status'], 'Retry after transient reverse-verify 503 must succeed');
        self::assertSame('Paid', GF_Paymos_Test_State::$entries[142]['payment_status']);
        self::assertSame(2, $attempts);
    }

    public function testR9A503WebhookSecretPrefixEnvParityValidationInPluginSettings(): void
    {
        // 1. Matching explicit prefixes pass (live+whsec_live_*, test+whsec_test_*)
        $liveOk = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                 => 'pk_live_merchant1',
            'api_secret'              => 'sk_live_secret1',
            'project_id'              => 'prj_live_1',
            'webhook_secret'          => 'whsec_live_primary1',
            'previous_webhook_secret' => 'whsec_live_prev0',
        ]);
        self::assertTrue($liveOk['valid']);

        $testOk = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                 => 'pk_test_merchant1',
            'api_secret'              => 'sk_test_secret1',
            'project_id'              => 'prj_test_1',
            'webhook_secret'          => 'whsec_test_primary1',
            'previous_webhook_secret' => 'whsec_test_prev0',
        ]);
        self::assertTrue($testOk['valid']);

        // 2. Generic unprefixed whsec_* remains accepted in BOTH live and sandbox modes for backward compatibility
        foreach ([['pk_live_gen', 'sk_live_gen'], ['pk_test_gen', 'sk_test_gen']] as [$k, $s]) {
            $genericOk = $this->addon->prepare_and_validate_plugin_settings([
                'api_key'                 => $k,
                'api_secret'              => $s,
                'project_id'              => 'prj_gen_1',
                'webhook_secret'          => 'whsec_generic_secret_123',
                'previous_webhook_secret' => 'whsec_generic_old_456',
            ]);
            self::assertTrue($genericOk['valid'], "Generic whsec_* must stay accepted with {$k}");
        }

        // 3. Conflicting explicit prefixes are rejected on BOTH primary and previous webhook secrets
        $liveWithTestPrimary = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'        => 'pk_live_merchant1',
            'api_secret'     => 'sk_live_secret1',
            'project_id'     => 'prj_live_1',
            'webhook_secret' => 'whsec_test_wrong_env',
        ]);
        self::assertFalse($liveWithTestPrimary['valid']);
        self::assertArrayHasKey('webhook_secret', $liveWithTestPrimary['errors']);

        $testWithLivePrimary = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'        => 'pk_test_merchant1',
            'api_secret'     => 'sk_test_secret1',
            'project_id'     => 'prj_test_1',
            'webhook_secret' => 'whsec_live_wrong_env',
        ]);
        self::assertFalse($testWithLivePrimary['valid']);
        self::assertArrayHasKey('webhook_secret', $testWithLivePrimary['errors']);

        $liveWithTestPrev = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                 => 'pk_live_merchant1',
            'api_secret'              => 'sk_live_secret1',
            'project_id'              => 'prj_live_1',
            'webhook_secret'          => 'whsec_live_primary1',
            'previous_webhook_secret' => 'whsec_test_prev_wrong',
        ]);
        self::assertFalse($liveWithTestPrev['valid']);
        self::assertArrayHasKey('previous_webhook_secret', $liveWithTestPrev['errors']);

        $testWithLivePrev = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                 => 'pk_test_merchant1',
            'api_secret'              => 'sk_test_secret1',
            'project_id'              => 'prj_test_1',
            'webhook_secret'          => 'whsec_test_primary1',
            'previous_webhook_secret' => 'whsec_live_prev_wrong',
        ]);
        self::assertFalse($testWithLivePrev['valid']);
        self::assertArrayHasKey('previous_webhook_secret', $testWithLivePrev['errors']);

        // 4. Switching pk_test_* -> pk_live_* while retaining stored whsec_test_* fails until replaced/cleared
        $this->addon->update_plugin_settings($testOk['settings']);
        $switchStale = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                 => 'pk_live_merchant1',
            'api_secret'              => 'sk_live_secret1',
            'project_id'              => 'prj_live_1',
            'webhook_secret'          => '',
            'previous_webhook_secret' => '',
        ], $testOk['settings']);
        self::assertFalse($switchStale['valid']);
        self::assertArrayHasKey('webhook_secret', $switchStale['errors']);
        self::assertArrayHasKey('previous_webhook_secret', $switchStale['errors']);

        $switchClean = $this->addon->prepare_and_validate_plugin_settings([
            'api_key'                       => 'pk_live_merchant1',
            'api_secret'                    => 'sk_live_secret1',
            'project_id'                    => 'prj_live_1',
            'webhook_secret'                => 'whsec_live_fresh',
            'previous_webhook_secret'       => '',
            'clear_previous_webhook_secret' => '1',
        ], $testOk['settings']);
        self::assertTrue($switchClean['valid']);
        self::assertSame('', $switchClean['settings']['previous_webhook_secret']);

        // 5. Individual GF field validators enforce explicit whsec_live_*/whsec_test_* parity
        $this->addon->clear_recorded_field_errors();
        $this->addon->set_posted_settings([
            'api_key'                 => 'pk_live_merchant1',
            'api_secret'              => 'sk_live_secret1',
            'webhook_secret'          => '',
            'previous_webhook_secret' => '',
        ]);
        $this->addon->validate_api_key_setting(['name' => 'api_key'], 'pk_live_merchant1');
        $this->addon->validate_webhook_secret_setting(['name' => 'webhook_secret'], '');
        $this->addon->validate_previous_webhook_secret_setting(['name' => 'previous_webhook_secret'], '');
        $fieldErrs = $this->addon->get_recorded_field_errors();
        self::assertArrayHasKey('api_key', $fieldErrs);
        self::assertArrayHasKey('webhook_secret', $fieldErrs);
        self::assertArrayHasKey('previous_webhook_secret', $fieldErrs);

        // Clearing previous_webhook_secret + supplying whsec_live_* clears all field errors
        $this->addon->clear_recorded_field_errors();
        $this->addon->set_posted_settings([
            'api_key'                       => 'pk_live_merchant1',
            'api_secret'                    => 'sk_live_secret1',
            'webhook_secret'                => 'whsec_live_fresh',
            'previous_webhook_secret'       => '',
            'clear_previous_webhook_secret' => '1',
        ]);
        $this->addon->validate_api_key_setting(['name' => 'api_key'], 'pk_live_merchant1');
        $this->addon->validate_webhook_secret_setting(['name' => 'webhook_secret'], 'whsec_live_fresh');
        $this->addon->validate_previous_webhook_secret_setting(['name' => 'previous_webhook_secret'], '');
        self::assertSame([], $this->addon->get_recorded_field_errors());

        // Generic unprefixed whsec_* passes field validators under both pk_live_* and pk_test_*
        $this->addon->clear_recorded_field_errors();
        $this->addon->set_posted_settings([
            'api_key'                       => 'pk_live_merchant1',
            'api_secret'                    => 'sk_live_secret1',
            'webhook_secret'                => 'whsec_generic_compat',
            'previous_webhook_secret'       => 'whsec_generic_prev',
            'clear_previous_webhook_secret' => '',
        ]);
        $this->addon->validate_api_key_setting(['name' => 'api_key'], 'pk_live_merchant1');
        $this->addon->validate_webhook_secret_setting(['name' => 'webhook_secret'], 'whsec_generic_compat');
        $this->addon->validate_previous_webhook_secret_setting(['name' => 'previous_webhook_secret'], 'whsec_generic_prev');
        self::assertSame([], $this->addon->get_recorded_field_errors());
    }
}
