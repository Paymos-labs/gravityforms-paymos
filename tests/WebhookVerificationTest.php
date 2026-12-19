<?php

/**
 * Tests for Paymos_GF_Webhook (X-Webhook-Signature, rotation, tolerance=0, framing, streaming cap, aliases).
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class WebhookVerificationTest extends TestCase
{
    public function testDualSecretRotationAndZeroToleranceSupport(): void
    {
        $body = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $primary = 'whsec_primary_key_1';
        $previous = 'whsec_previous_key_0';

        // Signed with previous secret verifies when previousSecret is supplied
        $headerPrev = Paymos_GF_Webhook::buildSignatureHeader($previous, 1700000000, $body);
        $resPrev = Paymos_GF_Webhook::verifyDetailed($body, $headerPrev, $primary, $previous, 300, 1700000050);
        self::assertTrue($resPrev['valid']);
        self::assertSame(1, $resPrev['matched_secret_index']);

        // Tolerance = 0 explicitly allowed: exact timestamp passes, +/- 1 second fails
        $headerPrimary = Paymos_GF_Webhook::buildSignatureHeader($primary, 1700000000, $body);
        self::assertTrue(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, 0, 1700000000));
        self::assertFalse(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, 0, 1700000001));
        self::assertFalse(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, 0, 1699999999));

        // Tolerance bounds: negative or > 86400 rejected
        self::assertFalse(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, -1, 1700000000));
        self::assertFalse(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, 86401, 1700000000));
        self::assertTrue(Paymos_GF_Webhook::verify($body, $headerPrimary, $primary, null, 86400, 1700086400));
    }

    public function testHeaderParsingStrictnessAndMalformedRejections(): void
    {
        $hex = str_repeat('a', 64);

        self::assertNotNull(Paymos_GF_Webhook::parseSignatureHeader("t=1700000000,v1={$hex}"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=0,v1={$hex}"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=01700000000,v1={$hex}"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=-1700000000,v1={$hex}"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader('t=1700000000,v1=' . str_repeat('A', 64)));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=1700000000,t=1700000000,v1={$hex}"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=1700000000,v1={$hex},extra=1"));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader("t=1700000000, v1={$hex}"));

        // > 16 v1 signatures rejected
        $seventeen = 't=1700000000,' . implode(',', array_fill(0, 17, 'v1=' . $hex));
        self::assertNull(Paymos_GF_Webhook::parseSignatureHeader($seventeen));
    }

    public function testRejectsForbiddenSignatureAliasesAndDuplicateHeaders(): void
    {
        $body = '{"event_id":"evt_alias","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        $secret = 'whsec_alias_test';
        $validHeader = Paymos_GF_Webhook::buildSignatureHeader($secret, 1700000000, $body);
        $aliasName = 'X-' . 'Paymos-Signature';

        // Alias alone rejected
        $onlyAlias = Paymos_GF_Webhook::verifyHeaders($body, [$aliasName => $validHeader], $secret, null, 300, 1700000000);
        self::assertFalse($onlyAlias['valid']);
        self::assertSame('forbidden_header_alias', $onlyAlias['reason']);

        // Alias alongside valid canonical X-Webhook-Signature STILL rejected!
        $both = Paymos_GF_Webhook::verifyHeaders(
            $body,
            [
                'X-Webhook-Signature' => $validHeader,
                $aliasName            => $validHeader,
            ],
            $secret,
            null,
            300,
            1700000000
        );
        self::assertFalse($both['valid']);
        self::assertSame('forbidden_header_alias', $both['reason']);

        // Duplicate X-Webhook-Signature headers rejected (list and case-variant map)
        $dupList = Paymos_GF_Webhook::verifyHeaders(
            $body,
            ['X-Webhook-Signature' => [$validHeader, $validHeader]],
            $secret,
            null,
            300,
            1700000000
        );
        self::assertFalse($dupList['valid']);
        self::assertSame('duplicate_signature_header', $dupList['reason']);

        $dupCase = Paymos_GF_Webhook::verifyHeaders(
            $body,
            [
                'X-Webhook-Signature' => $validHeader,
                'x-webhook-signature' => $validHeader,
            ],
            $secret,
            null,
            300,
            1700000000
        );
        self::assertFalse($dupCase['valid']);
        self::assertSame('duplicate_signature_header', $dupCase['reason']);
    }

    public function testStreamingBodyCapBeforeBufferingAndRfc9112Framing(): void
    {
        // Stream containing 1.5 MiB: readBoundedStream MUST stop at 1 MiB + 1 byte
        $stream = fopen('php://temp', 'r+b');
        self::assertTrue(is_resource($stream));
        fwrite($stream, str_repeat('A', 1500000));
        rewind($stream);
        $bounded = Paymos_GF_Webhook::readBoundedStream($stream, Paymos_GF_Webhook::MAX_BODY_BYTES);
        fclose($stream);
        self::assertSame(Paymos_GF_Webhook::MAX_BODY_BYTES + 1, strlen($bounded));

        // RFC 9112: Content-Length + Transfer-Encoding conflict -> 400
        $conflict = Paymos_GF_Webhook::validateRequestFraming([
            'Content-Length'    => '120',
            'Transfer-Encoding' => 'chunked',
        ]);
        self::assertNotNull($conflict);
        self::assertSame(400, $conflict->getStatus());

        // Content-Length > 1 MiB -> 413
        $tooLarge = Paymos_GF_Webhook::validateRequestFraming([
            'Content-Length' => (string) (Paymos_GF_Webhook::MAX_BODY_BYTES + 1),
        ]);
        self::assertNotNull($tooLarge);
        self::assertSame(413, $tooLarge->getStatus());

        // Valid chunked Transfer-Encoding passes
        self::assertNull(Paymos_GF_Webhook::validateRequestFraming([
            'Transfer-Encoding' => 'gzip, chunked',
        ]));

        // Duplicate JSON keys rejected fail-closed
        $dupJson = '{"event_id":"evt_1","event_id":"evt_2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
        self::assertTrue(Paymos_GF_Webhook::jsonHasDuplicateKeys($dupJson));
    }

    public function testNginxPhpFpmSyntheticEmptyCgiHeadersIgnored(): void
    {
        $headers = Paymos_GF_Webhook::collectRequestHeaders(
            [
                'CONTENT_LENGTH'           => '',
                'CONTENT_TYPE'             => '',
                'HTTP_CONTENT_TYPE'        => 'application/json; charset=utf-8',
                'HTTP_X_WEBHOOK_SIGNATURE' => 't=1700000000,v1=' . str_repeat('a', 64),
            ],
            [
                'Content-Length' => '',
                'Content-Type'   => '',
            ],
            'fpm-fcgi'
        );

        self::assertNull(Paymos_GF_Webhook::validateRequestFraming($headers));
        self::assertTrue(Paymos_GF_Webhook::hasValidJsonContentType($headers));
        self::assertTrue(Paymos_GF_Webhook::extractSignatureHeader($headers)['ok']);
    }
}
