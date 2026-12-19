<?php

/**
 * Tests for Paymos_GF_Signer (HMAC-SHA256, RFC 3986 encode-before-sort, 6-pass route/role/env policy).
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class SignerAndRoutePolicyTest extends TestCase
{
    public function testEmptyBodyHashesToEmptyStringNeverSha256OfEmpty(): void
    {
        self::assertSame('', Paymos_GF_Signer::sha256BodyHash(''));
        self::assertSame('', Paymos_GF_Signer::sha256BodyHash(null));
        self::assertNotSame(hash('sha256', ''), Paymos_GF_Signer::sha256BodyHash(''));
    }

    public function testRfc3986EncodeBeforeSortQueryCanonicalization(): void
    {
        // '-' (0x2D) stays '-', while '/' (0x2F) encodes to '%2F' (starts with '%', 0x25 < 0x2D).
        // Encode-before-sort MUST sort '%2F' BEFORE '-' (opposite of raw ASCII where '-' < '/').
        $canonical = Paymos_GF_Signer::canonicalizeQuery([
            'tag' => ['-dash', '/slash'],
        ]);
        self::assertSame('?tag=%2Fslash&tag=-dash', $canonical);

        // Space encodes as %20 (RFC 3986), never '+'
        self::assertSame('?note=hello%20world', Paymos_GF_Signer::canonicalizeQuery(['note' => 'hello world']));
    }

    public function testSixPassRouteVsRoleAndEnvironmentEnforcement(): void
    {
        $paymentLive = Paymos_GF_Redactor::classifyApiKey('pk_live_abc123');
        $paymentTest = Paymos_GF_Redactor::classifyApiKey('pk_test_abc123');
        $payoutLive = Paymos_GF_Redactor::classifyApiKey('rk_live_abc123');
        $payoutTest = Paymos_GF_Redactor::classifyApiKey('rk_test_abc123');

        // Valid pairings pass
        Paymos_GF_Signer::validateKeyForRoute($paymentLive, '/v1/invoices');
        Paymos_GF_Signer::validateKeyForRoute($paymentTest, '/v1/sandbox/invoices/inv_1/simulate-payment');
        Paymos_GF_Signer::validateKeyForRoute($payoutLive, '/v1/balances');
        Paymos_GF_Signer::validateKeyForRoute($payoutLive, '/v1/withdrawals');
        Paymos_GF_Signer::validateKeyForRoute($payoutTest, '/v1/sandbox/withdrawals/wdr_1/simulate-completion');

        // Unsigned /v1/time* MUST NEVER be signed (raw, uppercase, trailing slash, percent-encoded up to 6 passes)
        foreach (['/v1/time', '/v1/TIME/', '/v1/%74ime', '/v1/%2574ime', '/v1/time/now'] as $timePath) {
            self::assertTrue(Paymos_GF_Signer::isUnsignedRoute($timePath), "Expected unsigned route for {$timePath}");
            $threw = false;
            try {
                Paymos_GF_Signer::validateKeyForRoute($paymentTest, $timePath);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected signing refusal for {$timePath}");
        }

        // Cross-role and live-on-sandbox rejections (including percent-encoded routes)
        $forbidden = [
            [$paymentLive, '/v1/balances'],
            [$paymentTest, '/v1/%62alances'],
            [$paymentLive, '/v1/withdrawals'],
            [$paymentTest, '/v1/sandbox/withdrawals/wdr_1/simulate-completion'],
            [$payoutLive, '/v1/invoices'],
            [$payoutTest, '/v1/%69nvoices'],
            [$payoutLive, '/v1/payment-channels'],
            [$payoutLive, '/v1/refunds'],
            [$payoutTest, '/v1/sandbox/invoices/inv_1/simulate-payment'],
            [$paymentLive, '/v1/sandbox/invoices/inv_1/simulate-payment'],
            [$payoutLive, '/v1/sandbox/withdrawals/wdr_1/simulate-completion'],
            [$paymentTest, '/v1/invoices;matrix=1'],
            [$paymentTest, '/v1/invoices%3Bmatrix=1'],
            [$paymentTest, '/v1/invoices%253Bmatrix=1'],
        ];

        foreach ($forbidden as [$meta, $path]) {
            $threw = false;
            try {
                Paymos_GF_Signer::validateKeyForRoute($meta, $path);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected route/role refusal for {$meta['role']}/{$meta['environment']} on {$path}");
        }
    }

    public function testRejectsWidgetKeysAndEnvironmentMismatchAndEmbeddedSecrets(): void
    {
        // Reject wgt_* widget key
        $wgtThrew = false;
        try {
            Paymos_GF_Signer::signRequest('wgt_public123', 'sk_test_secret', 1700000000, 'GET', '/v1/invoices');
        } catch (InvalidArgumentException) {
            $wgtThrew = true;
        }
        self::assertTrue($wgtThrew);

        // Reject live/test credential mismatch
        $mismatchThrew = false;
        try {
            Paymos_GF_Signer::signRequest('pk_live_abc', 'sk_test_secret', 1700000000, 'GET', '/v1/invoices');
        } catch (InvalidArgumentException) {
            $mismatchThrew = true;
        }
        self::assertTrue($mismatchThrew);

        // Reject active secret embedded in query or path
        $embedThrew = false;
        try {
            Paymos_GF_Signer::signRequest(
                'pk_test_abc',
                'sk_test_secret',
                1700000000,
                'GET',
                '/v1/invoices',
                ['ref' => 'sk_test_secret']
            );
        } catch (InvalidArgumentException) {
            $embedThrew = true;
        }
        self::assertTrue($embedThrew);
    }
}
