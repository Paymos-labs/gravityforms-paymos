<?php

/**
 * Tests for Paymos_GF_Catalog and Paymos_GF_Validation.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class CatalogAndValidationTest extends TestCase
{
    public function testStablecoinsStrictlySeparateFromGoldBackedXaut(): void
    {
        self::assertSame(['USDT', 'USDC', 'USD1', 'DAI'], Paymos_GF_Catalog::STABLECOINS);
        self::assertSame(['XAUT'], Paymos_GF_Catalog::GOLD_BACKED_ASSETS);
        self::assertCount(5, Paymos_GF_Catalog::CRYPTO_CURRENCIES);

        foreach (['USDT', 'USDC', 'USD1', 'DAI'] as $coin) {
            self::assertTrue(Paymos_GF_Catalog::isStablecoin($coin));
            self::assertFalse(Paymos_GF_Catalog::isGoldBackedAsset($coin));
            self::assertSame('stablecoin', Paymos_GF_Catalog::assetKind($coin));
            self::assertSame(2, Paymos_GF_Catalog::currencyMinorUnits($coin));
        }

        self::assertFalse(Paymos_GF_Catalog::isStablecoin('XAUT'));
        self::assertTrue(Paymos_GF_Catalog::isGoldBackedAsset('XAUT'));
        self::assertTrue(Paymos_GF_Catalog::isCryptoCurrency('XAUT'));
        self::assertSame('gold_backed', Paymos_GF_Catalog::assetKind('XAUT'));
        self::assertSame(6, Paymos_GF_Catalog::currencyMinorUnits('XAUT'));
    }

    public function testDepositAndWithdrawalNetworksDistinguishNearAndSui(): void
    {
        self::assertCount(13, Paymos_GF_Catalog::DEPOSIT_NETWORKS);
        self::assertCount(11, Paymos_GF_Catalog::WITHDRAWAL_NETWORKS);
        self::assertCount(11, Paymos_GF_Catalog::PAYMENT_CHANNEL_NETWORKS);
        self::assertSame(['NEAR', 'SUI'], Paymos_GF_Catalog::DEPOSIT_ONLY_NETWORKS);

        foreach (['NEAR', 'SUI'] as $depositOnly) {
            self::assertTrue(Paymos_GF_Catalog::isDepositNetwork($depositOnly));
            self::assertFalse(Paymos_GF_Catalog::isWithdrawalNetwork($depositOnly));
            self::assertFalse(Paymos_GF_Catalog::isPaymentChannelNetwork($depositOnly));
        }

        foreach (Paymos_GF_Catalog::WITHDRAWAL_NETWORKS as $net) {
            self::assertTrue(Paymos_GF_Catalog::isDepositNetwork($net));
            self::assertTrue(Paymos_GF_Catalog::isWithdrawalNetwork($net));
            self::assertTrue(Paymos_GF_Catalog::isPaymentChannelNetwork($net));
        }
    }

    public function testFortyFiveFiatCurrenciesAndExactMinorUnits(): void
    {
        self::assertCount(45, Paymos_GF_Catalog::FIAT_MINOR_UNITS);
        self::assertCount(50, Paymos_GF_Catalog::supportedCurrencies());

        $zero = array_keys(array_filter(Paymos_GF_Catalog::FIAT_MINOR_UNITS, static fn(int $d): bool => $d === 0));
        $three = array_keys(array_filter(Paymos_GF_Catalog::FIAT_MINOR_UNITS, static fn(int $d): bool => $d === 3));
        $two = array_keys(array_filter(Paymos_GF_Catalog::FIAT_MINOR_UNITS, static fn(int $d): bool => $d === 2));

        self::assertSame(['JPY', 'KRW', 'VND', 'CLP'], $zero);
        self::assertSame(['BHD', 'KWD'], $three);
        self::assertCount(39, $two);

        self::assertSame('1000', Paymos_GF_Validation::formatAmountForCurrency('1000', 'JPY'));
        self::assertSame('12.500', Paymos_GF_Validation::formatAmountForCurrency('12.5', 'KWD'));
        self::assertSame('49.99', Paymos_GF_Validation::formatAmountForCurrency('49.99', 'USD'));
        self::assertSame('0.125000', Paymos_GF_Validation::formatAmountForCurrency('0.125', 'XAUT'));
    }

    public function testNineInvoiceStatusesAndEighteenWebhookEvents(): void
    {
        self::assertSame(
            [
                'awaiting_client',
                'awaiting_payment',
                'confirming',
                'underpaid_waiting',
                'paid',
                'paid_over',
                'underpaid',
                'expired',
                'cancelled',
            ],
            Paymos_GF_Catalog::INVOICE_STATUSES
        );
        self::assertCount(18, Paymos_GF_Catalog::WEBHOOK_EVENTS);
        self::assertCount(9, Paymos_GF_Catalog::INVOICE_WEBHOOK_EVENTS);
        self::assertCount(3, Paymos_GF_Catalog::PAYMENT_CHANNEL_WEBHOOK_EVENTS);
        self::assertCount(6, Paymos_GF_Catalog::WITHDRAWAL_WEBHOOK_EVENTS);

        foreach (Paymos_GF_Catalog::INVOICE_STATUSES as $status) {
            self::assertTrue(Paymos_GF_Catalog::isInvoiceStatus($status));
        }
        foreach (Paymos_GF_Catalog::WEBHOOK_EVENTS as $event) {
            self::assertTrue(Paymos_GF_Catalog::isWebhookEvent($event));
        }
    }

    public function testApiBaseUrlStrictLockAndExplicitLoopbackOptIn(): void
    {
        self::assertSame('https://api.paymos.io', Paymos_GF_Validation::validateApiBaseUrl('https://api.paymos.io'));
        self::assertSame('https://api.paymos.io', Paymos_GF_Validation::validateApiBaseUrl('https://api.paymos.io/'));

        // Explicit loopback opt-in allows ONLY 127.0.0.1, localhost, and [::1] with valid port
        self::assertSame(
            'http://127.0.0.1:8080',
            Paymos_GF_Validation::validateApiBaseUrl('http://127.0.0.1:8080/', true)
        );
        self::assertSame(
            'http://localhost:9001',
            Paymos_GF_Validation::validateApiBaseUrl('http://localhost:9001', true)
        );
        self::assertSame(
            'http://[::1]:8443',
            Paymos_GF_Validation::validateApiBaseUrl('http://[::1]:8443', true)
        );

        $rejected = [
            ['http://127.0.0.1:8080', false],
            ['http://localhost:8080', false],
            ['http://[::1]:8080', false],
            ['http://api.paymos.io', true],
            ['https://api.paymos.io:443', false],
            ['https://api.paymos.io/v1', false],
            ['https://evil.example.com', true],
            ['https://api.paymos.io.evil.example', true],
            ['https://user@api.paymos.io', false],
            ['http://127.0.0.1:0', true],
            ['http://127.0.0.1:65536', true],
            ['http://127.0.0.1', true],
            ['http://169.254.169.254:80', true],
            ['https://API.PAYMOS.IO', false],
            ['https://api.paymos.io;foo=1', false],
        ];

        foreach ($rejected as [$url, $allowLoopback]) {
            $threw = false;
            try {
                Paymos_GF_Validation::validateApiBaseUrl($url, $allowLoopback);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected base URL rejection for {$url}");
        }
    }

    public function testHostedCheckoutUrlStrictAllowlist(): void
    {
        self::assertSame(
            'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX',
            Paymos_GF_Validation::validateHostedCheckoutUrl('https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX')
        );
        self::assertSame(
            'https://pay.paymos.io/i/inv_prod_1',
            Paymos_GF_Validation::validateHostedCheckoutUrl('https://pay.paymos.io/i/inv_prod_1')
        );

        $invalidUrls = [
            'http://checkout.paymos.io/invoice/inv_1',
            'https://checkout.paymos.io:443/invoice/inv_1',
            'https://checkout.paymos.io/invoice/inv_1?next=https://evil.example',
            'https://checkout.paymos.io/invoice/inv_1#frag',
            'https://checkout.paymos.io/invoice/inv_1/extra',
            'https://checkout.paymos.io/invoice/..',
            'https://checkout.paymos.io/i/inv_1',
            'https://pay.paymos.io/invoice/inv_1',
            'https://' . 'paymos.io/invoice/inv_1',
            'https://evil.example/invoice/inv_1',
            'https://user@checkout.paymos.io/invoice/inv_1',
            'https://checkout.paymos.io/invoice/inv_%2e%2e',
            'https://checkout.paymos.io/invoice/sk_test_leak123',
            'https://CHECKOUT.PAYMOS.IO/invoice/inv_1',
        ];

        foreach ($invalidUrls as $url) {
            self::assertFalse(
                Paymos_GF_Validation::isValidHostedCheckoutUrl($url),
                "Expected Hosted Checkout URL rejection for {$url}"
            );
        }
    }

    public function testSixPassApiPathValidatorRejectsMatrixParamsTraversalAndOverEncoding(): void
    {
        self::assertSame('/v1/invoices', Paymos_GF_Validation::validateApiPath('/v1/invoices'));
        self::assertSame('/v1/invoices/inv_123/cancel', Paymos_GF_Validation::validateApiPath('/v1/invoices/inv_123/cancel'));

        $badPaths = [
            '/v1/invoices;jsessionid=1',
            '/v1/invoices%3Bjsessionid=1',
            '/v1/invoices%253Bjsessionid=1',
            '/v1/invoices%25253Bfoo',
            '/v1/invoices%25252525253Bfoo', // 6 passes exposing ';'
            '/v1/invoices/' . str_repeat('%25', 7) . '61', // >6 passes over-encoding
            '/v1/invoices/../balances',
            '/v1/invoices/%2e%2e/balances',
            '/v1/invoices/%252e%252e/balances',
            '/v1//invoices',
            '/v1/invoices\\balances',
            '/v1/invoices?foo=1',
            '/v1/invoices#frag',
            '/v1/invoices/%0a',
            'v1/invoices',
            '/v1/invoices/%ZZ',
        ];

        foreach ($badPaths as $bad) {
            $threw = false;
            try {
                Paymos_GF_Validation::validateApiPath($bad);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected API path rejection for {$bad}");
        }
    }
}
