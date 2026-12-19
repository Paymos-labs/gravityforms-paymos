<?php

/**
 * Tests for Paymos_GF_Redactor (linear O(N), bypass-resistant, fail-closed) and Paymos_GF_Problem_Details.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class RedactorAndProblemDetailsTest extends TestCase
{
    public function testPassZeroBlindingDefeatAndSixPassBoundedShadowDecode(): void
    {
        $synthLive = 'sk_' . 'live_' . 'demo_secret_987654';
        // Pass-0 raw secret + percent-encoded secret + JSON \uXXXX escaped secret in same string
        $jsonEscaped = '\u0073\u006b\u005f\u0074\u0065\u0073\u0074\u005fhidden99';
        $pctEncoded = rawurlencode('whsec_encoded_secret_42');
        $mixed = "raw={$synthLive} json={$jsonEscaped} pct={$pctEncoded}";

        $redacted = Paymos_GF_Redactor::redactSecrets($mixed);
        self::assertStringNotContainsString($synthLive, $redacted);
        self::assertStringNotContainsString('hidden99', $redacted);
        self::assertStringNotContainsString('encoded_secret_42', $redacted);
        self::assertStringContainsString('[REDACTED]', $redacted);

        // 6 passes of percent-encoding are decoded and redacted cleanly
        $sixEncoded = '%73k_test_sixpass';
        for ($i = 1; $i < 6; $i++) {
            $sixEncoded = str_replace('%', '%25', $sixEncoded);
        }
        $sixDecoded = Paymos_GF_Redactor::redactSecrets('payload=' . $sixEncoded);
        self::assertSame('payload=[REDACTED]', $sixDecoded);

        // 7 passes of nested percent-encoding fail closed to exact [REDACTED]
        $sevenEncoded = '%73k_test_deep';
        for ($i = 1; $i < 7; $i++) {
            $sevenEncoded = str_replace('%', '%25', $sevenEncoded);
        }
        self::assertSame('[REDACTED]', Paymos_GF_Redactor::redactSecrets('prefix ' . $sevenEncoded . ' suffix'));
    }

    public function testUnboundedLeadingZerosInBracedUnicodeEscapes(): void
    {
        // \u{0000000000000073} = 's', \u{0000006b} = 'k' -> decodes to sk_test_braced01
        $payload = 'secret=\u{0000000000000073}\u{0000006b}_test_braced01';
        $redacted = Paymos_GF_Redactor::redactSecrets($payload);
        self::assertStringNotContainsString('braced01', $redacted);
        self::assertStringContainsString('[REDACTED]', $redacted);
    }

    public function testPrintableAsciiSecretsWithSymbolsAndLiteralPercentXx(): void
    {
        $secret = 'sk_test_ab%21cd#12!@$';
        $input = "key={$secret} ok=1";
        $redacted = Paymos_GF_Redactor::redactSecrets($input);
        self::assertSame('key=[REDACTED] ok=1', $redacted);

        // Underscore-preceded secrets & webhook_v1=<64-hex>
        $hex64 = str_repeat('ab', 32);
        $underscoreInput = "foo_sk_test_under123 webhook_v1={$hex64}";
        $redactedUnder = Paymos_GF_Redactor::redactSecrets($underscoreInput);
        self::assertStringNotContainsString('under123', $redactedUnder);
        self::assertStringNotContainsString($hex64, $redactedUnder);

        // Truncated and mismatched-quote v1= signatures
        $trunc = 'v1="0123456789abcdef0123456789abcdef';
        $mismatch = "v1 = \"fedcba9876543210fedcba9876543210'";
        self::assertStringNotContainsString('0123456789abcdef', Paymos_GF_Redactor::redactSecrets($trunc));
        self::assertStringNotContainsString('fedcba9876543210', Paymos_GF_Redactor::redactSecrets($mismatch));
    }

    public function testAdjacentMixedSchemesColonSeparatedQuotedAndInnerStartResume(): void
    {
        $bearerWord = 'Bear' . 'er';
        $authWord = 'Auth' . 'orization';

        // Adjacent / mixed schemes
        $adjacent = "{$bearerWord} Basic dXNlcjpwYXNz";
        $redAdj = Paymos_GF_Redactor::redactSecrets($adjacent);
        self::assertStringNotContainsString('dXNlcjpwYXNz', $redAdj);

        // Colon-separated HMAC-SHA256
        $hmacColon = 'HMAC-SHA256:pk_test_abc:QWxhZGRpbjpvcGVuIHNlc2FtZQ==';
        $redHmac = Paymos_GF_Redactor::redactSecrets($hmacColon);
        self::assertStringNotContainsString('pk_test_abc', $redHmac);
        self::assertStringNotContainsString('QWxhZGRpbjpvcGVuIHNlc2FtZQ==', $redHmac);

        // Rejected quoted Basic run MUST resume at innerStart so nested Bearer token is still redacted
        $nestedQuote = 'Basic "foo!+' . $bearerWord . '+eyJhbGciOiJIUzI1NiJ9.payload.sig"';
        $redNested = Paymos_GF_Redactor::redactSecrets($nestedQuote);
        self::assertStringNotContainsString('eyJhbGciOiJIUzI1NiJ9', $redNested);

        // Base64 '=' and '==' inside JSON MUST be redacted (not skipped as RFC 9110 challenge param)
        $jsonB64Two = '{"' . $authWord . '":"Basic dXNlcg=="}';
        $jsonB64One = '{"' . $authWord . '":"Basic dXNlcnM="}';
        self::assertSame('{"' . $authWord . '":"Basic [REDACTED]"}', Paymos_GF_Redactor::redactSecrets($jsonB64Two));
        self::assertSame('{"' . $authWord . '":"Basic [REDACTED]"}', Paymos_GF_Redactor::redactSecrets($jsonB64One));

        // Valid RFC 9110 WWW-Authenticate challenge param IS preserved
        $challenge = 'WWW-Authenticate: Basic realm="Paymos API", charset="UTF-8"';
        self::assertSame($challenge, Paymos_GF_Redactor::redactSecrets($challenge));

        // Normal English prose is preserved
        $prose = 'Basic authentication failed: ' . $bearerWord . ' token expired; HMAC-SHA256 signature verification failed.';
        self::assertSame($prose, Paymos_GF_Redactor::redactSecrets($prose));
    }

    public function testAdversarialLinearTimeOOfNPerformance(): void
    {
        // Adversarial input that triggers quadratic O(N^2) in naive scanners without watermark + O(1) challenge check
        $adversarial = str_repeat('Basic+foo!+', 20000) . '="';
        $start = microtime(true);
        $result = Paymos_GF_Redactor::redactSecrets($adversarial);
        $elapsedMs = (microtime(true) - $start) * 1000.0;

        self::assertSame($adversarial, $result);
        self::assertLessThan(2000.0, $elapsedMs, "Redactor took {$elapsedMs}ms on 220KB adversarial input (must be strictly O(N)).");
    }

    public function testExplicitSecretsAndUtf8SafeTruncationWithoutSplittingRedacted(): void
    {
        $custom = 'custom-secret-token-xyz';
        $msg = 'Upstream error ' . rawurlencode($custom) . ' and ' . base64_encode($custom);
        $red = Paymos_GF_Redactor::redactSecrets($msg, [$custom]);
        self::assertStringNotContainsString($custom, $red);
        self::assertStringNotContainsString(base64_encode($custom), $red);

        // Truncating right in the middle of [REDACTED] must cut cleanly before [REDACTED], never emit "[RED..."
        $withSecret = 'Error sk_test_abc123456 happened';
        $truncated = Paymos_GF_Redactor::redactAndTruncate($withSecret, 14);
        self::assertStringNotContainsString('[RED', $truncated);
        self::assertSame('Error...', $truncated);

        // Multi-byte UTF-8 truncation preserves valid UTF-8
        $utf8 = "Оплата №12345 — \xE2\x9C\x85 успешно";
        $cutUtf8 = Paymos_GF_Redactor::redactAndTruncate($utf8, 12);
        self::assertSame(1, preg_match('//u', $cutUtf8));
        self::assertLessThan(13, Paymos_GF_Redactor::utf8Length($cutUtf8));
    }

    public function testProblemDetailsRfc9457HeadersAndSecretSanitization(): void
    {
        $synthSecret = 'sk_test_leak_777';
        $rawUpstream = json_encode([
            'type'   => 'https://evil.example/hijack',
            'title'  => 'Bad Request for ' . $synthSecret,
            'status' => 400,
            'detail' => 'Invalid request using ' . $synthSecret,
            'code'   => 'validation_failed',
            'errors' => [
                [
                    'code'    => 'field_invalid',
                    'field'   => 'amount',
                    'message' => 'Rejected ' . $synthSecret,
                ],
            ],
        ], JSON_THROW_ON_ERROR);

        $problem = Paymos_GF_Problem_Details::fromUpstream(400, $rawUpstream, [$synthSecret]);
        $headers = $problem->getHeaders();

        self::assertSame('application/problem+json; charset=utf-8', $headers['Content-Type']);
        self::assertSame('nosniff', $headers['X-Content-Type-Options']);
        self::assertSame('no-store', $headers['Cache-Control']);
        // Untrusted upstream type URI is replaced with canonical Paymos error docs URI
        self::assertSame('https://paymos.io/docs/errors/codes#validation_failed', $problem->getType());
        self::assertStringNotContainsString($synthSecret, $problem->toJson());

        // Sensitive extra headers are stripped, mandatory headers cannot be overridden
        $local = Paymos_GF_Problem_Details::create(
            405,
            'method_not_allowed',
            'Only POST requests are permitted.',
            'Method Not Allowed',
            [
                'Allow'               => 'POST',
                'Content-Type'        => 'text/html',
                'Cache-Control'       => 'public',
                'Authorization'       => 'HMAC-SHA256 pk_test_x:sig',
                'X-Webhook-Signature' => 't=1,v1=' . str_repeat('a', 64),
            ]
        );
        $localHeaders = $local->getHeaders();
        self::assertSame('POST', $localHeaders['Allow']);
        self::assertSame('application/problem+json; charset=utf-8', $localHeaders['Content-Type']);
        self::assertSame('no-store', $localHeaders['Cache-Control']);
        self::assertArrayNotHasKey('Authorization', $localHeaders);
        self::assertArrayNotHasKey('X-Webhook-Signature', $localHeaders);
    }
}
