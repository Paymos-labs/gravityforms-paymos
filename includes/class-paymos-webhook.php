<?php

/**
 * Paymos Payments for Gravity Forms — Fail-Closed X-Webhook-Signature Verifier & HTTP Framing Guard.
 *
 * @package Paymos_GravityForms
 * @link    https://paymos.io/docs/webhooks/verify
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

if (!defined('ABSPATH') && !defined('GRAVITYFORMS_PAYMOS_STANDALONE')) {
    exit;
}

/**
 * Strict, fail-closed verifier and HTTP framing guard for Paymos X-Webhook-Signature deliveries.
 *
 * Security invariants:
 * - Strictly accepts ONLY X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...] (t > 0).
 * - Rejects non-canonical signature header aliases even when X-Webhook-Signature is also present.
 * - Enforces RFC 9110 header name syntax and rejects duplicate X-Webhook-Signature headers.
 * - Evaluates EVERY (secret, v1) pair across primary and optional rotated previous whsec_* secret
 *   in constant time using hash_equals() with ZERO early exit and constant-work dummy padding when
 *   secrets are unconfigured (zero secret-presence oracle).
 * - Supports configurable replay tolerance 0..86400s (explicitly allowing 0).
 * - Enforces a streaming 1 MiB body cap BEFORE full buffering plus RFC 9112 framing checks.
 * - Strict UTF-8 validation, depth-bounded JSON decoding (<= 32), duplicate JSON key rejection,
 *   and uniform RFC 9457 ProblemDetails error envelopes with fixed safe detail strings.
 */
final class Paymos_GF_Webhook
{
    public const SIGNATURE_HEADER = Paymos_GF_Catalog::WEBHOOK_SIGNATURE_HEADER;
    public const DEFAULT_TOLERANCE_SECONDS = Paymos_GF_Catalog::DEFAULT_WEBHOOK_TOLERANCE_SECONDS;
    public const MIN_TOLERANCE_SECONDS = Paymos_GF_Catalog::MIN_WEBHOOK_TOLERANCE_SECONDS;
    public const MAX_TOLERANCE_SECONDS = Paymos_GF_Catalog::MAX_WEBHOOK_TOLERANCE_SECONDS;
    public const MAX_HEADER_BYTES = 8192;
    public const MAX_BODY_BYTES = Paymos_GF_Catalog::MAX_WEBHOOK_BODY_BYTES; // 1 MiB
    public const MAX_SIGNATURES = 16;
    public const MAX_SECRETS = 8;
    public const MAX_JSON_DEPTH = 32;

    private const VISIBLE_ASCII_ONLY_RE = '/\A[\x21-\x7E]+\z/';
    private const CANONICAL_POSITIVE_INT_RE = '/\A[1-9][0-9]*\z/';
    private const LOWER_HEX_64_RE = '/\A[0-9a-f]{64}\z/';
    private const RFC9110_HEADER_NAME_RE = '/\A[A-Za-z0-9!#$%&\'*+\-.^_`|~]+\z/';
    private const HEADER_VALUE_FORBIDDEN_RE = '/[\x00-\x08\x0A-\x1F\x7F]/';
    private const DUMMY_TIMING_KEY = 'whsec_dummy_constant_work_padding_key';

    /**
     * Return lowercase non-canonical signature header names that MUST always be rejected.
     *
     * @return list<string>
     */
    public static function forbiddenSignatureAliases(): array
    {
        $vendor = 'paymos';

        return [
            'x-' . $vendor . '-signature',
            'x-' . $vendor . '-webhook',
            'x-' . $vendor . '-webhook-signature',
            $vendor . '-signature',
            'x-signature',
            'x-hub-signature',
            'x-hub-signature-256',
        ];
    }

    public static function isValidRfc9110HeaderName(mixed $name): bool
    {
        return is_string($name) && $name !== '' && preg_match(self::RFC9110_HEADER_NAME_RE, $name) === 1;
    }

    /**
     * Compute a lowercase 64-char hex HMAC-SHA256 webhook signature over "{t}.{rawBody}".
     *
     * @throws InvalidArgumentException
     */
    public static function signPayload(string $secret, int $timestamp, string $rawBody): string
    {
        $cleanSecret = Paymos_GF_Redactor::validateWebhookSecret($secret);
        if ($timestamp <= 0 || $timestamp > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP) {
            throw new InvalidArgumentException(
                'Webhook timestamp must be between 1 and ' . Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP . '.'
            );
        }
        if (preg_match('//u', $rawBody) !== 1) {
            throw new InvalidArgumentException('Webhook raw body must be valid UTF-8.');
        }

        return hash_hmac('sha256', $timestamp . '.' . $rawBody, $cleanSecret);
    }

    /**
     * Build a canonical X-Webhook-Signature header value ("t={unix},v1={hex}[,v1={hex}]").
     *
     * @throws InvalidArgumentException
     */
    public static function buildSignatureHeader(
        string $secret,
        int $timestamp,
        string $rawBody,
        ?string $secondarySecret = null
    ): string {
        $parts = [
            't=' . $timestamp,
            'v1=' . self::signPayload($secret, $timestamp, $rawBody),
        ];
        if ($secondarySecret !== null && $secondarySecret !== '') {
            $parts[] = 'v1=' . self::signPayload($secondarySecret, $timestamp, $rawBody);
        }

        return implode(',', $parts);
    }

    /**
     * Strictly parse X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...].
     *
     * Rejects non-visible ASCII (including whitespace/controls), leading zeros on t=,
     * t <= 0, duplicate t=, uppercase/non-64-char hex, unknown keys, and >16 v1= entries.
     *
     * @return array{timestamp:int, timestamp_str:string, signatures:list<string>}|null
     */
    public static function parseSignatureHeader(?string $header): ?array
    {
        if (
            $header === null
            || $header === ''
            || strlen($header) > self::MAX_HEADER_BYTES
            || preg_match(self::VISIBLE_ASCII_ONLY_RE, $header) !== 1
        ) {
            return null;
        }

        $timestamp = null;
        $timestampStr = '';
        $timestampCount = 0;
        $signatures = [];

        foreach (explode(',', $header) as $part) {
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }
            [$key, $value] = explode('=', $part, 2);
            if ($key === '' || $value === '' || str_contains($value, '=')) {
                return null;
            }

            if ($key === 't') {
                $timestampCount++;
                if (
                    $timestampCount > 1
                    || preg_match(self::CANONICAL_POSITIVE_INT_RE, $value) !== 1
                    || strlen($value) > 12
                ) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs) || $parsedTs > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP) {
                    return null;
                }
                $timestamp = $parsedTs;
                $timestampStr = $value;
            } elseif ($key === 'v1') {
                if (preg_match(self::LOWER_HEX_64_RE, $value) !== 1 || count($signatures) >= self::MAX_SIGNATURES) {
                    return null;
                }
                $signatures[] = $value;
            } else {
                // Reject unknown parameters fail-closed
                return null;
            }
        }

        if ($timestamp === null || $timestampCount !== 1 || $signatures === []) {
            return null;
        }

        return [
            'timestamp'     => $timestamp,
            'timestamp_str' => $timestampStr,
            'signatures'    => $signatures,
        ];
    }

    /**
     * Extract the single canonical X-Webhook-Signature header with RFC 9110 validation.
     *
     * Rejects invalid RFC 9110 header names, control chars in values, non-canonical
     * signature aliases (even when X-Webhook-Signature is also present), and missing
     * or duplicate X-Webhook-Signature headers.
     *
     * @param array<int|string, mixed> $headers Map of name => string|list<string> OR list of [name, value] pairs.
     * @return array{ok:bool, header:?string, reason:?string}
     */
    public static function extractSignatureHeader(array $headers): array
    {
        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            return ['ok' => false, 'header' => null, 'reason' => 'invalid_header_name'];
        }

        $forbidden = array_flip(self::forbiddenSignatureAliases());
        $matched = [];

        foreach ($pairs as [$name, $value]) {
            if (!self::isValidRfc9110HeaderName($name)) {
                return ['ok' => false, 'header' => null, 'reason' => 'invalid_header_name'];
            }
            if (
                preg_match('//u', $value) !== 1
                || preg_match(self::HEADER_VALUE_FORBIDDEN_RE, $value) === 1
                || preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1
            ) {
                return ['ok' => false, 'header' => null, 'reason' => 'invalid_header_value'];
            }
            $lower = strtolower($name);
            if (isset($forbidden[$lower])) {
                return ['ok' => false, 'header' => null, 'reason' => 'forbidden_header_alias'];
            }
            if ($lower === 'x-webhook-signature') {
                $matched[] = $value;
            }
        }

        if ($matched === []) {
            return ['ok' => false, 'header' => null, 'reason' => 'missing_signature'];
        }
        if (count($matched) > 1) {
            return ['ok' => false, 'header' => null, 'reason' => 'duplicate_signature_header'];
        }

        $raw = $matched[0];
        if (strlen($raw) > self::MAX_HEADER_BYTES || $raw !== trim($raw)) {
            return ['ok' => false, 'header' => null, 'reason' => 'malformed_header'];
        }

        return ['ok' => true, 'header' => $raw, 'reason' => null];
    }

    /**
     * Verify X-Webhook-Signature in constant time across ALL (secret, v1) pairs with zero early exit.
     *
     * Explicitly supports tolerance 0..86400s (allowing 0) and primary + rotated previous whsec_* secret.
     * Runs constant-work dummy HMAC evaluation even when secrets are unconfigured to avoid timing oracles.
     *
     * @param string|list<string>|null $secret
     * @return array{
     *   valid:bool,
     *   reason:?string,
     *   timestamp:?int,
     *   matched_index:?int,
     *   matched_secret_index:?int,
     *   signature_count:int,
     *   skew_seconds:?int
     * }
     */
    public static function verifyDetailed(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): array {
        $fail = static fn(
            string $reason,
            ?int $ts = null,
            int $sigCount = 0,
            ?int $skew = null
        ): array => [
            'valid'                => false,
            'reason'               => $reason,
            'timestamp'            => $ts,
            'matched_index'        => null,
            'matched_secret_index' => null,
            'signature_count'      => $sigCount,
            'skew_seconds'         => $skew,
        ];

        if ($maxBodyBytes < 1) {
            return $fail('invalid_max_body_bytes');
        }
        if (strlen($rawBody) > $maxBodyBytes) {
            return $fail('payload_too_large');
        }
        if (preg_match('//u', $rawBody) !== 1) {
            return $fail('invalid_body');
        }
        if ($toleranceSeconds < self::MIN_TOLERANCE_SECONDS || $toleranceSeconds > self::MAX_TOLERANCE_SECONDS) {
            return $fail('invalid_tolerance');
        }

        $current = $nowSeconds ?? time();
        if ($current <= 0 || $current > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP) {
            return $fail('invalid_timestamp');
        }

        $parsed = self::parseSignatureHeader($signatureHeader);
        if ($parsed === null) {
            return $fail($signatureHeader === null || $signatureHeader === '' ? 'missing_signature' : 'malformed_header');
        }

        $secrets = self::normalizeSecrets($secret, $previousSecret);
        $hasConfiguredSecrets = ($secrets !== null && $secrets !== []);
        $evalSecrets = $hasConfiguredSecrets ? $secrets : [self::DUMMY_TIMING_KEY];

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $sigCount = count($signatures);
        $skew = abs($current - $timestamp);
        $withinWindow = ($skew <= $toleranceSeconds);

        $signedPayload = $parsed['timestamp_str'] . '.' . $rawBody;
        $expectedDigests = [];
        foreach ($evalSecrets as $activeSecret) {
            $expectedDigests[] = hash_hmac('sha256', $signedPayload, $activeSecret, true);
        }
        $candidateDigests = [];
        foreach ($signatures as $sigHex) {
            $bin = hex2bin($sigHex);
            $candidateDigests[] = is_string($bin) ? $bin : str_repeat("\x00", 32);
        }

        // Constant-time comparison across EVERY (secret, v1) pair with ZERO early exit
        $matched = 0;
        $matchedIndex = null;
        $matchedSecretIndex = null;
        foreach ($expectedDigests as $secretIdx => $expectedBin) {
            foreach ($candidateDigests as $sigIdx => $candidateBin) {
                if (hash_equals($expectedBin, $candidateBin)) {
                    $matched |= 1;
                    if ($matchedIndex === null) {
                        $matchedIndex = $sigIdx;
                        $matchedSecretIndex = $secretIdx;
                    }
                }
            }
        }

        if (!$hasConfiguredSecrets) {
            return $fail('invalid_secret', $timestamp, $sigCount, $skew);
        }
        if (!$withinWindow) {
            return $fail('timestamp_skew', $timestamp, $sigCount, $skew);
        }
        if ($matched === 1 && $matchedIndex !== null) {
            return [
                'valid'                => true,
                'reason'               => null,
                'timestamp'            => $timestamp,
                'matched_index'        => $matchedIndex,
                'matched_secret_index' => $matchedSecretIndex,
                'signature_count'      => $sigCount,
                'skew_seconds'         => $skew,
            ];
        }

        return $fail('signature_mismatch', $timestamp, $sigCount, $skew);
    }

    /**
     * Boolean shorthand for constant-time X-Webhook-Signature verification.
     *
     * @param string|list<string>|null $secret
     */
    public static function verify(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): bool {
        return self::verifyDetailed(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        )['valid'];
    }

    /**
     * Validate RFC 9110 headers (rejecting aliases/duplicates) and verify signature in one call.
     *
     * @param array<int|string, mixed> $headers
     * @param string|list<string>|null $secret
     * @return array{
     *   valid:bool,
     *   reason:?string,
     *   timestamp:?int,
     *   matched_index:?int,
     *   matched_secret_index:?int,
     *   signature_count:int,
     *   skew_seconds:?int
     * }
     */
    public static function verifyHeaders(
        string $rawBody,
        array $headers,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): array {
        $extracted = self::extractSignatureHeader($headers);
        if (!$extracted['ok']) {
            return [
                'valid'                => false,
                'reason'               => $extracted['reason'] ?? 'invalid_signature',
                'timestamp'            => null,
                'matched_index'        => null,
                'matched_secret_index' => null,
                'signature_count'      => 0,
                'skew_seconds'         => null,
            ];
        }

        return self::verifyDetailed(
            $rawBody,
            $extracted['header'],
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        );
    }

    /**
     * Verify signature against exact raw UTF-8 bytes FIRST, then strictly decode and validate
     * the canonical Paymos webhook event envelope (rejecting duplicate JSON keys & deep nesting).
     *
     * @param string|list<string>|null $secret
     * @param list<int>                $allowedVersions
     * @return array<string, mixed>
     * @throws RuntimeException Code 401 on signature failure, 413 on oversized body, 400 on JSON/envelope failure.
     */
    public static function verifyAndDecode(
        string $rawBody,
        ?string $signatureHeader,
        string|array|null $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $nowSeconds = null,
        array $allowedVersions = [1, 2],
        int $maxBodyBytes = self::MAX_BODY_BYTES
    ): array {
        if (strlen($rawBody) > $maxBodyBytes) {
            throw new RuntimeException('Webhook payload exceeds the 1 MiB limit.', 413);
        }

        $verification = self::verifyDetailed(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $nowSeconds,
            $maxBodyBytes
        );
        if (!$verification['valid']) {
            throw new RuntimeException('Webhook signature verification failed.', 401);
        }

        return self::decodeAndValidateEnvelope($rawBody, $allowedVersions);
    }

    /**
     * Strictly decode a verified raw UTF-8 webhook body and validate its canonical envelope.
     *
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     * @throws RuntimeException Code 400 on malformed JSON, duplicate keys, or invalid envelope.
     */
    public static function decodeAndValidateEnvelope(string $rawBody, array $allowedVersions = [1, 2]): array
    {
        if (trim($rawBody) === '' || str_contains($rawBody, "\x00") || preg_match('//u', $rawBody) !== 1) {
            throw new RuntimeException('Webhook body must be a non-empty valid UTF-8 JSON object without NUL bytes.', 400);
        }
        if (self::jsonHasDuplicateKeys($rawBody, self::MAX_JSON_DEPTH)) {
            throw new RuntimeException('Webhook JSON payload must not contain duplicate object keys or excessive depth.', 400);
        }

        try {
            $rawObj = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new RuntimeException('Webhook body is not valid JSON.', 400);
        }

        if (!$rawObj instanceof \stdClass || !is_array($decoded)) {
            throw new RuntimeException('Webhook payload must be a JSON object.', 400);
        }

        if (self::decodedContainsNul($decoded)) {
            throw new RuntimeException('Webhook JSON payload must not contain NUL bytes.', 400);
        }

        $eventId = $decoded['event_id'] ?? null;
        if (
            !is_string($eventId)
            || $eventId === ''
            || $eventId !== trim($eventId)
            || preg_match('/\A[A-Za-z0-9._:-]{1,128}\z/', $eventId) !== 1
        ) {
            throw new RuntimeException('Webhook payload requires a valid string event_id.', 400);
        }

        $eventType = $decoded['event_type'] ?? null;
        if (
            !is_string($eventType)
            || $eventType === ''
            || $eventType !== trim($eventType)
            || preg_match('/\A[a-z0-9._-]{3,128}\z/', $eventType) !== 1
        ) {
            throw new RuntimeException('Webhook payload requires a valid string event_type.', 400);
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw new RuntimeException('Webhook payload schema version is missing or unsupported.', 400);
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw new RuntimeException('Webhook payload requires a non-negative integer occurred_at.', 400);
        }

        if (!property_exists($rawObj, 'data') || !$rawObj->data instanceof \stdClass || !is_array($decoded['data'])) {
            throw new RuntimeException('Webhook payload requires an object data field.', 400);
        }

        return $decoded;
    }

    /**
     * Build a uniform, non-oracle RFC 9457 ProblemDetails error response for webhook failures.
     *
     * Every authentication, missing/duplicate/aliased header, unconfigured secret, timestamp skew,
     * and HMAC failure emits the EXACT SAME HTTP 401 response (zero secret-presence oracle).
     */
    public static function problemForFailure(int $status): Paymos_GF_Problem_Details
    {
        return match ($status) {
            405 => Paymos_GF_Problem_Details::create(
                405,
                'method_not_allowed',
                'Only POST requests are permitted for webhook deliveries.',
                'Method Not Allowed',
                ['Allow' => 'POST']
            ),
            413 => Paymos_GF_Problem_Details::create(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB limit.',
                'Payload Too Large'
            ),
            415 => Paymos_GF_Problem_Details::create(
                415,
                'unsupported_media_type',
                'Webhook requests must use Content-Type: application/json.',
                'Unsupported Media Type'
            ),
            400 => Paymos_GF_Problem_Details::create(
                400,
                'invalid_payload',
                'Webhook body must be a valid Paymos event JSON object.',
                'Bad Request'
            ),
            409 => Paymos_GF_Problem_Details::create(
                409,
                'entry_invoice_mismatch',
                'Webhook invoice binding does not match the recorded Gravity Forms entry.',
                'Conflict'
            ),
            500 => Paymos_GF_Problem_Details::create(
                500,
                'webhook_processing_failed',
                'Unable to process webhook event.',
                'Internal Server Error'
            ),
            503 => Paymos_GF_Problem_Details::create(
                503,
                'webhook_temporarily_unavailable',
                'Webhook entry is temporarily locked for concurrent processing; please retry.',
                'Service Unavailable'
            ),
            default => Paymos_GF_Problem_Details::create(
                401,
                'invalid_signature',
                'Webhook signature verification failed.',
                'Unauthorized'
            ),
        };
    }

    /**
     * Reject any non-identity or duplicate Content-Encoding header (e.g. gzip, deflate, br, zstd,
     * identity+gzip) with RFC 9457 415 Unsupported Media Type BEFORE reading the request body.
     *
     * @param array<int|string, mixed> $headers
     */
    public static function validateContentEncoding(array $headers): ?Paymos_GF_Problem_Details
    {
        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            return Paymos_GF_Problem_Details::create(
                400,
                'invalid_request_headers',
                'Malformed HTTP request headers.',
                'Bad Request'
            );
        }

        $values = [];
        foreach ($pairs as [$name, $value]) {
            if (strtolower($name) === 'content-encoding') {
                $values[] = $value;
            }
        }

        if ($values === []) {
            return null;
        }

        if (count($values) !== 1) {
            return Paymos_GF_Problem_Details::create(
                415,
                'unsupported_media_type',
                'Multiple Content-Encoding headers are not supported for webhook requests.',
                'Unsupported Media Type'
            );
        }

        $raw = $values[0];
        if (
            Paymos_GF_Redactor::containsControlChar($raw)
            || str_contains($raw, ',')
            || strtolower(trim($raw)) !== 'identity'
        ) {
            return Paymos_GF_Problem_Details::create(
                415,
                'unsupported_media_type',
                'Compressed or non-identity Content-Encoding is not supported for webhook requests.',
                'Unsupported Media Type'
            );
        }

        return null;
    }

    /**
     * Validate that Content-Type is strictly application/json (with optional charset=utf-8).
     *
     * @param array<int|string, mixed> $headers
     */
    public static function hasValidJsonContentType(array $headers): bool
    {
        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            return false;
        }

        $matches = [];
        foreach ($pairs as [$name, $value]) {
            if (strtolower($name) === 'content-type') {
                $matches[] = $value;
            }
        }
        if (count($matches) !== 1) {
            return false;
        }

        $raw = $matches[0];
        if (Paymos_GF_Redactor::containsControlChar($raw) || strlen($raw) > 256) {
            return false;
        }

        $parts = explode(';', trim($raw));
        if (strtolower(trim($parts[0])) !== 'application/json') {
            return false;
        }

        $seenCharset = false;
        $count = count($parts);
        for ($i = 1; $i < $count; $i++) {
            $param = trim($parts[$i]);
            if ($param === '') {
                continue;
            }
            if (!str_contains($param, '=')) {
                return false;
            }
            [$pKey, $pVal] = explode('=', $param, 2);
            $pKey = strtolower(trim($pKey));
            $pVal = strtolower(trim($pVal));
            if (strlen($pVal) >= 2 && str_starts_with($pVal, '"') && str_ends_with($pVal, '"')) {
                $pVal = substr($pVal, 1, -1);
            }
            if ($pKey !== 'charset' || $seenCharset || $pVal !== 'utf-8') {
                return false;
            }
            $seenCharset = true;
        }

        return true;
    }

    /**
     * Validate RFC 9112 §6.3 HTTP message framing headers (Content-Length & Transfer-Encoding).
     *
     * @param array<int|string, mixed> $headers
     */
    public static function validateRequestFraming(array $headers): ?Paymos_GF_Problem_Details
    {
        $pairs = self::normalizeHeaderPairs($headers);
        if ($pairs === null) {
            return Paymos_GF_Problem_Details::create(
                400,
                'invalid_request_headers',
                'Malformed HTTP request headers.',
                'Bad Request'
            );
        }

        $clValues = [];
        $teValues = [];
        foreach ($pairs as [$name, $value]) {
            $lower = strtolower($name);
            if ($lower === 'content-length') {
                $clValues[] = $value;
            } elseif ($lower === 'transfer-encoding') {
                $teValues[] = $value;
            }
        }

        $hasCl = $clValues !== [];
        $hasTe = $teValues !== [];

        if ($hasCl && $hasTe) {
            return Paymos_GF_Problem_Details::create(
                400,
                'invalid_request_headers',
                'Request must not include both Content-Length and Transfer-Encoding headers.',
                'Bad Request'
            );
        }

        if ($hasTe) {
            $allowedCodings = ['chunked', 'compress', 'deflate', 'gzip', 'x-gzip'];
            $codings = [];
            foreach ($teValues as $rawTe) {
                if (Paymos_GF_Redactor::containsControlChar($rawTe) || trim($rawTe) === '') {
                    return Paymos_GF_Problem_Details::create(
                        400,
                        'invalid_request_headers',
                        'Invalid Transfer-Encoding header.',
                        'Bad Request'
                    );
                }
                foreach (explode(',', trim($rawTe)) as $part) {
                    $coding = strtolower(trim($part));
                    if ($coding === '' || !in_array($coding, $allowedCodings, true)) {
                        return Paymos_GF_Problem_Details::create(
                            400,
                            'invalid_request_headers',
                            'Unsupported or malformed Transfer-Encoding header.',
                            'Bad Request'
                        );
                    }
                    $codings[] = $coding;
                }
            }
            if (
                $codings === []
                || end($codings) !== 'chunked'
                || count(array_keys($codings, 'chunked', true)) !== 1
            ) {
                return Paymos_GF_Problem_Details::create(
                    400,
                    'invalid_request_headers',
                    'Transfer-Encoding must apply chunked exactly once as the final coding.',
                    'Bad Request'
                );
            }
        }

        if ($hasCl) {
            if (count($clValues) !== 1) {
                return Paymos_GF_Problem_Details::create(
                    400,
                    'invalid_request_headers',
                    'Multiple Content-Length headers are not permitted.',
                    'Bad Request'
                );
            }
            $rawStr = $clValues[0];
            if (Paymos_GF_Redactor::containsControlChar($rawStr) || str_contains($rawStr, ',')) {
                return Paymos_GF_Problem_Details::create(
                    400,
                    'invalid_request_headers',
                    'Malformed Content-Length header.',
                    'Bad Request'
                );
            }
            $trimmedCl = trim($rawStr);
            if (preg_match('/\A(?:0|[1-9][0-9]*)\z/', $trimmedCl) !== 1) {
                return Paymos_GF_Problem_Details::create(
                    400,
                    'invalid_request_headers',
                    'Content-Length must be a canonical non-negative integer without leading zeros.',
                    'Bad Request'
                );
            }
            $parsedCl = filter_var($trimmedCl, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (!is_int($parsedCl) || $parsedCl > self::MAX_BODY_BYTES) {
                return self::problemForFailure(413);
            }
        }

        return null;
    }

    /**
     * Collect incoming HTTP request headers safely across Apache, Nginx+PHP-FPM, FastCGI, and CLI.
     *
     * Ignores synthetic empty CGI $_SERVER['CONTENT_LENGTH'] === '' and $_SERVER['CONTENT_TYPE'] === ''
     * entries while preserving conflicting security-sensitive duplicates as lists.
     *
     * @param array<string, mixed>|null  $server
     * @param array<string, string>|null $rawAllHeaders
     * @return array<string, string|list<string>>
     */
    public static function collectRequestHeaders(
        ?array $server = null,
        ?array $rawAllHeaders = null,
        ?string $sapi = null
    ): array {
        $serverMap = $server ?? $_SERVER;
        $effectiveSapi = $sapi ?? \PHP_SAPI;
        $headers = [];
        $lowerKeyMap = [];
        $securityHeaders = array_merge(
            ['content-length', 'transfer-encoding', 'content-type', 'content-encoding', 'x-webhook-signature'],
            self::forbiddenSignatureAliases()
        );

        $record = static function (string $name, string $value) use (&$headers, &$lowerKeyMap, $securityHeaders): void {
            $lower = strtolower(trim($name));
            if ($lower === '') {
                return;
            }
            if (!array_key_exists($lower, $lowerKeyMap)) {
                $headers[$name] = $value;
                $lowerKeyMap[$lower] = $name;

                return;
            }
            if (!in_array($lower, $securityHeaders, true)) {
                return;
            }
            $existingKey = $lowerKeyMap[$lower];
            $existingVal = $headers[$existingKey];
            if (is_array($existingVal)) {
                if (!in_array(trim($value), array_map('trim', $existingVal), true)) {
                    $existingVal[] = $value;
                    $headers[$existingKey] = $existingVal;
                }
            } elseif (trim($existingVal) !== trim($value)) {
                $headers[$existingKey] = [$existingVal, $value];
            }
        };

        $isCgiSapi = in_array($effectiveSapi, ['fpm-fcgi', 'cgi-fcgi', 'cgi', 'litespeed'], true);
        $syntheticEmptyHeaders = ['content-length' => true, 'content-type' => true, 'x-webhook-signature' => true];
        $isSyntheticEmptyCgi = static function (string $headerLower) use ($isCgiSapi, $serverMap, $syntheticEmptyHeaders): bool {
            if (!$isCgiSapi || !isset($syntheticEmptyHeaders[$headerLower])) {
                return false;
            }
            $httpKey = 'HTTP_' . strtoupper(str_replace('-', '_', $headerLower));
            $cgiKey = strtoupper(str_replace('-', '_', $headerLower));

            $hasEmptyCgi = array_key_exists($cgiKey, $serverMap) && $serverMap[$cgiKey] === '';
            $hasEmptyHttp = array_key_exists($httpKey, $serverMap) && $serverMap[$httpKey] === '';
            $hasNonEmptyHttp = array_key_exists($httpKey, $serverMap) && $serverMap[$httpKey] !== '';
            $hasNonEmptyCgi = array_key_exists($cgiKey, $serverMap) && $serverMap[$cgiKey] !== '';

            return $hasEmptyCgi || $hasEmptyHttp || (!$hasNonEmptyHttp && !$hasNonEmptyCgi);
        };

        $all = $rawAllHeaders;
        if ($all === null && $server === null && function_exists('getallheaders')) {
            $fetched = getallheaders();
            $all = is_array($fetched) ? $fetched : null;
        }

        if (is_array($all)) {
            foreach ($all as $k => $v) {
                if (!is_string($k) || !is_string($v)) {
                    continue;
                }
                $lowerK = strtolower(trim($k));
                if ($v === '' && $isSyntheticEmptyCgi($lowerK)) {
                    continue;
                }
                $record($k, $v);
            }
        }

        foreach ($serverMap as $key => $value) {
            if (!is_string($key) || !is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace('_', '-', strtolower(substr($key, 5)));
                if ($value === '' && $isCgiSapi && isset($syntheticEmptyHeaders[$headerName])) {
                    continue;
                }
                $record($headerName, $value);
            } elseif ($key === 'CONTENT_TYPE' && $value !== '') {
                $record('content-type', $value);
            } elseif ($key === 'CONTENT_LENGTH' && $value !== '') {
                $record('content-length', $value);
            }
        }

        return $headers;
    }

    /**
     * Read from a PHP stream up to ($maxBytes + 1) bytes using bounded 8 KiB chunks
     * BEFORE buffering the full payload, defeating oversized body memory bombs.
     *
     * @param resource $stream
     */
    public static function readBoundedStream($stream, int $maxBytes = self::MAX_BODY_BYTES): string
    {
        if (!is_resource($stream)) {
            return '';
        }

        $limit = max(0, $maxBytes) + 1;
        $buffer = '';
        $received = 0;

        while (!feof($stream) && $received < $limit) {
            $chunkSize = min(8192, $limit - $received);
            $chunk = fread($stream, $chunkSize);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $received += strlen($chunk);
        }

        return $buffer;
    }

    /**
     * Read php://input with a strict streaming 1 MiB + 1 byte cap.
     */
    public static function readPhpInputBounded(int $maxBytes = self::MAX_BODY_BYTES): string
    {
        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            return '';
        }
        try {
            return self::readBoundedStream($stream, $maxBytes);
        } finally {
            fclose($stream);
        }
    }

    /**
     * Linear O(N) depth-bounded JSON scanner detecting duplicate keys at any object nesting level
     * and failing closed when nesting exceeds $maxDepth (default MAX_JSON_DEPTH = 32).
     */
    public static function jsonHasDuplicateKeys(string $json, int $maxDepth = self::MAX_JSON_DEPTH): bool
    {
        $len = strlen($json);
        $i = 0;
        $depthLimit = max(1, $maxDepth);
        /** @var list<array{type:'object'|'array', keys:array<string, true>, expect_key:bool}> */
        $stack = [];

        while ($i < $len) {
            $ch = $json[$i];
            if ($ch === ' ' || $ch === "\t" || $ch === "\r" || $ch === "\n") {
                $i++;
                continue;
            }

            if ($ch === '{') {
                if (count($stack) >= $depthLimit) {
                    return true;
                }
                $stack[] = ['type' => 'object', 'keys' => [], 'expect_key' => true];
                $i++;
                continue;
            }
            if ($ch === '[') {
                if (count($stack) >= $depthLimit) {
                    return true;
                }
                $stack[] = ['type' => 'array', 'keys' => [], 'expect_key' => false];
                $i++;
                continue;
            }
            if ($ch === '}' || $ch === ']') {
                array_pop($stack);
                $i++;
                continue;
            }
            if ($ch === ',') {
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object') {
                    $stack[$topIdx]['expect_key'] = true;
                }
                $i++;
                continue;
            }
            if ($ch === ':') {
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object') {
                    $stack[$topIdx]['expect_key'] = false;
                }
                $i++;
                continue;
            }
            if ($ch === '"') {
                $start = $i;
                $i++;
                while ($i < $len) {
                    if ($json[$i] === '\\') {
                        $i += 2;
                        continue;
                    }
                    if ($json[$i] === '"') {
                        $i++;
                        break;
                    }
                    $i++;
                }
                $topIdx = count($stack) - 1;
                if ($topIdx >= 0 && $stack[$topIdx]['type'] === 'object' && $stack[$topIdx]['expect_key']) {
                    $rawStringToken = substr($json, $start, $i - $start);
                    try {
                        $decodedKey = json_decode($rawStringToken, true, 2, JSON_THROW_ON_ERROR);
                    } catch (\JsonException) {
                        return true;
                    }
                    if (!is_string($decodedKey)) {
                        return true;
                    }
                    if (isset($stack[$topIdx]['keys'][$decodedKey])) {
                        return true;
                    }
                    $stack[$topIdx]['keys'][$decodedKey] = true;
                    $stack[$topIdx]['expect_key'] = false;
                }
                continue;
            }

            $i++;
        }

        return false;
    }

    /**
     * Recursively detect any embedded NUL byte (including decoded \u0000) in JSON keys or string values.
     */
    private static function decodedContainsNul(mixed $node): bool
    {
        if (is_string($node)) {
            return str_contains($node, "\x00");
        }
        if (is_array($node)) {
            foreach ($node as $key => $val) {
                if (is_string($key) && str_contains($key, "\x00")) {
                    return true;
                }
                if (self::decodedContainsNul($val)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * @param string|list<string>|null $secret
     * @return list<string>|null
     */
    private static function normalizeSecrets(string|array|null $secret, ?string $previousSecret): ?array
    {
        if ($secret === null) {
            return null;
        }

        $candidates = is_array($secret) ? $secret : [$secret];
        if ($previousSecret !== null && $previousSecret !== '') {
            $candidates[] = $previousSecret;
        }
        if ($candidates === [] || count($candidates) > self::MAX_SECRETS) {
            return null;
        }

        $unique = [];
        foreach ($candidates as $item) {
            if (!is_string($item)) {
                return null;
            }
            try {
                $clean = Paymos_GF_Redactor::validateWebhookSecret($item);
            } catch (InvalidArgumentException) {
                return null;
            }
            $unique[$clean] = true;
        }

        $result = array_keys($unique);

        return $result !== [] ? $result : null;
    }

    /**
     * Normalize header input (assoc map or list of [name, value] tuples) into validated string pairs.
     *
     * @param array<int|string, mixed> $headers
     * @return list<array{0:string, 1:string}>|null
     */
    private static function normalizeHeaderPairs(array $headers): ?array
    {
        $pairs = [];

        if (array_is_list($headers) && $headers !== []) {
            foreach ($headers as $entry) {
                if (
                    !is_array($entry)
                    || count($entry) !== 2
                    || !isset($entry[0], $entry[1])
                    || !is_string($entry[0])
                    || !is_string($entry[1])
                ) {
                    return null;
                }
                $pairs[] = [$entry[0], $entry[1]];
            }

            return $pairs;
        }

        foreach ($headers as $name => $value) {
            if (!is_string($name)) {
                return null;
            }
            if (is_string($value)) {
                $pairs[] = [$name, $value];
            } elseif (is_array($value)) {
                if ($value === []) {
                    $pairs[] = [$name, ''];
                } else {
                    foreach ($value as $item) {
                        if (!is_string($item)) {
                            return null;
                        }
                        $pairs[] = [$name, $item];
                    }
                }
            } else {
                return null;
            }
        }

        return $pairs;
    }
}
