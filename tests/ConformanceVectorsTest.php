<?php

/**
 * Conformance Vector Tests pinning all 20 canonical vectors from contract.json.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class ConformanceVectorsTest extends TestCase
{
    /** @var array<string, mixed> */
    private static array $contract = [];

    /**
     * @return array<string, mixed>
     */
    private static function contract(): array
    {
        if (self::$contract === []) {
            $raw = file_get_contents(__DIR__ . '/fixtures/contract.json');
            self::assertTrue(is_string($raw), 'Expected string value.');
            /** @var array<string, mixed> $decoded */
            $decoded = json_decode($raw, true, 64, JSON_THROW_ON_ERROR);
            self::$contract = $decoded;
        }

        return self::$contract;
    }

    public function testVector01PostSigning(): void
    {
        $vec = self::contract()['vectors']['post_signing'];
        $signed = Paymos_GF_Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );

        self::assertSame($vec['body_sha256'], $signed['body_hash']);
        self::assertSame('AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=', $signed['signature']);
        self::assertSame($vec['signature'], $signed['signature']);
        self::assertSame($vec['authorization'], $signed['authorization']);
        self::assertSame($vec['timestamp'], $signed['headers']['X-Request-Timestamp']);
    }

    public function testVector02PostEmptyBodySigning(): void
    {
        $vec = self::contract()['vectors']['post_empty_body_signing'];
        $signed = Paymos_GF_Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );

        // Empty body MUST hash to "" (never sha256("") = e3b0c442...)
        self::assertSame('', $signed['body_hash']);
        self::assertSame('3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=', $signed['signature']);
        self::assertSame($vec['signature'], $signed['signature']);
        self::assertSame($vec['authorization'], $signed['authorization']);
    }

    public function testVector03GetQuerySigning(): void
    {
        $vec = self::contract()['vectors']['get_query_signing'];

        // Verify both raw canonical query string AND unsorted array input produce identical signature
        $signedFromStr = Paymos_GF_Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            $vec['query'],
            $vec['body']
        );
        $signedFromMap = Paymos_GF_Signer::signRequest(
            $vec['api_key'],
            $vec['api_secret'],
            $vec['timestamp'],
            $vec['method'],
            $vec['path'],
            [
                'status'     => ['paid_over', 'paid'],
                'project_id' => 'prj/a',
                'limit'      => 50,
            ],
            ''
        );

        self::assertSame('O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=', $signedFromStr['signature']);
        self::assertSame($vec['signature'], $signedFromStr['signature']);
        self::assertSame($vec['signature'], $signedFromMap['signature']);
    }

    public function testVector04CanonicalWebhookWithMultiV1(): void
    {
        $vec = self::contract()['vectors']['webhook'];
        $computed = Paymos_GF_Webhook::signPayload($vec['secret'], (int) $vec['timestamp'], $vec['raw_body']);
        self::assertSame('8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b', $computed);
        self::assertSame($vec['signature'], $computed);

        $detailed = Paymos_GF_Webhook::verifyDetailed(
            $vec['raw_body'],
            $vec['header'],
            $vec['secret'],
            null,
            (int) $vec['tolerance_seconds'],
            (int) $vec['now']
        );
        self::assertTrue($detailed['valid']);
        self::assertSame(1, $detailed['matched_index']);
        self::assertSame(2, $detailed['signature_count']);

        $event = Paymos_GF_Webhook::verifyAndDecode(
            $vec['raw_body'],
            $vec['header'],
            $vec['secret'],
            null,
            (int) $vec['tolerance_seconds'],
            (int) $vec['now']
        );
        self::assertSame('evt_123', $event['event_id']);
        self::assertSame('invoice.paid', $event['event_type']);
        self::assertSame('inv_123', $event['data']['invoice_id']);
    }

    public function testVectors05Through20AllSixteenTonWebhooks(): void
    {
        $tonSection = self::contract()['vectors']['ton_webhooks'];
        $secret = (string) $tonSection['secret'];
        $now = (int) $tonSection['now'];
        $vectors = $tonSection['vectors'];

        self::assertCount(16, $vectors);

        foreach ($vectors as $vec) {
            $event = Paymos_GF_Webhook::verifyAndDecode(
                $vec['raw_body'],
                $vec['header'],
                $secret,
                null,
                300,
                $now,
                [1, 2]
            );

            self::assertSame($vec['event_id'], $event['event_id'], 'Failed event_id for ' . $vec['name']);
            self::assertSame($vec['event_type'], $event['event_type'], 'Failed event_type for ' . $vec['name']);
            self::assertSame($vec['version'], $event['version'], 'Failed version for ' . $vec['name']);
            self::assertTrue(Paymos_GF_Catalog::isWebhookEvent($event['event_type']));

            foreach ($vec['expect'] as $check) {
                $cursor = $event['data'];
                foreach ($check['path'] as $segment) {
                    self::assertTrue(is_array($cursor) && array_key_exists($segment, $cursor), 'Missing path in ' . $vec['name']);
                    $cursor = $cursor[$segment];
                }
                self::assertSame($check['value'], $cursor, 'Mismatch for ' . $vec['name'] . ' -> ' . implode('.', $check['path']));
            }
        }
    }

    public function testProblemDetailsFlatAndMultiContractVectors(): void
    {
        $pd = self::contract()['vectors']['problem_details'];

        $flat = Paymos_GF_Problem_Details::fromUpstream(409, json_encode($pd['flat'], JSON_THROW_ON_ERROR));
        self::assertSame(409, $flat->getStatus());
        self::assertSame('conflict', $flat->getCode());
        self::assertSame('Conflict.', $flat->getDetail());
        self::assertSame('client_request_id', $flat->getField());
        self::assertSame('about:blank', $flat->getType());
        self::assertCount(0, $flat->getFieldErrors());

        $multi = Paymos_GF_Problem_Details::fromUpstream(400, json_encode($pd['multi'], JSON_THROW_ON_ERROR));
        self::assertSame(400, $multi->getStatus());
        self::assertSame('validation_failed', $multi->getCode());
        self::assertSame('Validation failed.', $multi->getDetail());
        self::assertNull($multi->getField());
        $items = $multi->getFieldErrors();
        self::assertCount(1, $items);
        $firstItem = reset($items);
        self::assertTrue(is_array($firstItem));
        self::assertSame('field_required', $firstItem['code']);
        self::assertSame('address', $firstItem['field']);
        self::assertSame('Required.', $firstItem['message']);
    }

    public function testInvoiceProductsAndRefundContractVectors(): void
    {
        $invoices = self::contract()['vectors']['invoices'];
        $capturedBodies = [];
        $responses = [
            $invoices['create_single_product']['response'],
            $invoices['create_multi_product']['response'],
            $invoices['legacy_without_products']['response'],
            $invoices['null_products']['response'],
        ];
        $idx = 0;

        $client = new Paymos_GF_Client(
            'pk_test_key',
            'sk_test_secret',
            'prj_1',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static function (string $method, string $url, array $headers, string $body) use (&$capturedBodies, &$idx, $responses): array {
                $capturedBodies[] = json_decode($body, true, 32, JSON_THROW_ON_ERROR);
                $resp = $responses[$idx++];

                return [
                    'status' => 201,
                    'body'   => json_encode($resp, JSON_THROW_ON_ERROR),
                ];
            },
            static fn(): int => 1700000000
        );

        foreach (['create_single_product', 'create_multi_product', 'legacy_without_products', 'null_products'] as $name) {
            $res = $client->createInvoice($invoices[$name]['body']);
            self::assertSame($invoices[$name]['response']['invoice_id'], $res['invoice_id']);
            self::assertTrue(Paymos_GF_Validation::isValidHostedCheckoutUrl($res['payment_url']));
        }

        // null products must be omitted on the wire
        self::assertArrayNotHasKey('products', $capturedBodies[3]);

        // Refunds reject forbidden server-calculated finance fields
        $refundVec = self::contract()['vectors']['refunds']['create'];
        foreach ($refundVec['rejected_fields'] as $forbiddenField) {
            $threw = false;
            try {
                $client->createRefund('inv_74BPZFhr9qy9Uz2fbRkdJX', 'full', 'refund-order-1', [$forbiddenField => '10.00']);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected createRefund to reject forbidden field {$forbiddenField}");
        }
    }
}
