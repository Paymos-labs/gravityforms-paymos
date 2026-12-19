<?php

/**
 * Paymos Payments for Gravity Forms — Canonical HMAC-SHA256 Request Signer & Route/Role Validator.
 *
 * @package Paymos_GravityForms
 * @link    https://paymos.io/docs/overview
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

if (!defined('ABSPATH') && !defined('GRAVITYFORMS_PAYMOS_STANDALONE')) {
    exit;
}

/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer and 6-pass route/role/env validator.
 *
 * Wire contract:
 *   Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
 *   X-Request-Timestamp: {unix_seconds}
 *
 * Canonical 5-line string:
 *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query_with_optional_leading_question_mark}\n{body_hash}
 *
 * Empty body hashes to the empty string "" (NEVER sha256("")).
 */
final class Paymos_GF_Signer
{
    private const ASCII_METHOD_RE = '/\A[A-Za-z]{3,16}\z/';
    private const CANONICAL_POSITIVE_INT_RE = '/\A[1-9][0-9]*\z/';
    private const BAD_PERCENT_ESCAPE_RE = '/%(?![0-9A-Fa-f]{2})/';
    private const ENCODED_CONTROL_RE = '/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i';
    private const INVALID_QUERY_RE = '/[\x00-\x1F\x7F-\xFF\s#]/';

    /**
     * Compute lowercase hex SHA-256 of exact UTF-8 body bytes, or "" when body is empty.
     *
     * @throws InvalidArgumentException
     */
    public static function sha256BodyHash(?string $body = null): string
    {
        if ($body === null || $body === '') {
            return '';
        }
        if (preg_match('//u', $body) !== 1) {
            throw new InvalidArgumentException('Request body must be valid UTF-8.');
        }

        return hash('sha256', $body);
    }

    /**
     * Build a canonical Paymos query string using RFC 3986 encode-before-sort with leading "?".
     *
     * @param array<string, mixed>|string|null $params
     * @throws InvalidArgumentException
     */
    public static function canonicalizeQuery(array|string|null $params): string
    {
        if ($params === null || $params === '' || $params === []) {
            return '';
        }
        if ($params === '?') {
            throw new InvalidArgumentException('Query string must not be a bare "?".');
        }

        $encodedPairs = [];

        if (is_string($params)) {
            if (!Paymos_GF_Validation::isAsciiOnly($params) || preg_match(self::INVALID_QUERY_RE, $params) === 1) {
                throw new InvalidArgumentException(
                    'Query string must be printable ASCII without "#", whitespace, or controls.'
                );
            }
            $rawQuery = str_starts_with($params, '?') ? substr($params, 1) : $params;
            if ($rawQuery === '') {
                throw new InvalidArgumentException('Query string must not be a bare "?".');
            }
            if (str_contains($rawQuery, '?')) {
                throw new InvalidArgumentException('Query string must not contain multiple "?" characters.');
            }

            foreach (explode('&', $rawQuery) as $pair) {
                if ($pair === '' || !str_contains($pair, '=')) {
                    throw new InvalidArgumentException('Each query parameter must be formatted as key=value.');
                }
                [$rawKey, $rawVal] = explode('=', $pair, 2);
                if ($rawKey === '' || $rawVal === '') {
                    throw new InvalidArgumentException('Query parameters must have non-empty keys and values.');
                }
                if (
                    preg_match(self::BAD_PERCENT_ESCAPE_RE, $rawKey) === 1
                    || preg_match(self::BAD_PERCENT_ESCAPE_RE, $rawVal) === 1
                    || preg_match(self::ENCODED_CONTROL_RE, $rawKey) === 1
                    || preg_match(self::ENCODED_CONTROL_RE, $rawVal) === 1
                ) {
                    throw new InvalidArgumentException('Query string contains malformed or disallowed percent-encoding.');
                }
                $decKey = rawurldecode($rawKey);
                $decVal = rawurldecode($rawVal);
                if (
                    $decKey === ''
                    || $decVal === ''
                    || preg_match('//u', $decKey) !== 1
                    || preg_match('//u', $decVal) !== 1
                    || Paymos_GF_Redactor::containsControlChar($decKey)
                    || Paymos_GF_Redactor::containsControlChar($decVal)
                ) {
                    throw new InvalidArgumentException('Query parameters contain invalid UTF-8 or control characters.');
                }
                self::rejectCredentialPrefixInValue($rawKey, 'Query parameter key');
                self::rejectCredentialPrefixInValue($decKey, 'Query parameter key');
                self::rejectCredentialPrefixInValue($rawVal, 'Query parameter value');
                self::rejectCredentialPrefixInValue($decVal, 'Query parameter value');

                $encodedPairs[] = [
                    Paymos_GF_Validation::rfc3986Encode($decKey),
                    Paymos_GF_Validation::rfc3986Encode($decVal),
                ];
            }
        } else {
            foreach ($params as $key => $rawValue) {
                if (!is_string($key) || $key === '' || Paymos_GF_Redactor::containsControlChar($key)) {
                    throw new InvalidArgumentException('Query parameter keys must be non-empty UTF-8 strings without controls.');
                }
                self::rejectCredentialPrefixInValue($key, 'Query parameter key');
                if ($rawValue === null) {
                    continue;
                }
                $encKey = Paymos_GF_Validation::rfc3986Encode($key);

                if (is_array($rawValue)) {
                    if ($rawValue === []) {
                        throw new InvalidArgumentException("Query filter \"{$key}\" cannot be empty.");
                    }
                    foreach ($rawValue as $item) {
                        if (is_bool($item) || (!is_string($item) && !is_int($item))) {
                            throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                        }
                        $itemStr = (string) $item;
                        if ($itemStr === '' || Paymos_GF_Redactor::containsControlChar($itemStr)) {
                            throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                        }
                        self::rejectCredentialPrefixInValue($itemStr, 'Query parameter value');
                        $encodedPairs[] = [$encKey, Paymos_GF_Validation::rfc3986Encode($itemStr)];
                    }
                } else {
                    if (is_bool($rawValue) || (!is_string($rawValue) && !is_int($rawValue))) {
                        throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                    }
                    $valStr = (string) $rawValue;
                    if ($valStr === '' || Paymos_GF_Redactor::containsControlChar($valStr)) {
                        throw new InvalidArgumentException("Invalid query filter value for \"{$key}\".");
                    }
                    self::rejectCredentialPrefixInValue($valStr, 'Query parameter value');
                    $encodedPairs[] = [$encKey, Paymos_GF_Validation::rfc3986Encode($valStr)];
                }
            }
        }

        if ($encodedPairs === []) {
            return '';
        }

        // RFC 3986 encode-before-sort: sort lexicographically by encoded key, then encoded value
        usort(
            $encodedPairs,
            static fn(array $a, array $b): int => strcmp($a[0], $b[0]) ?: strcmp($a[1], $b[1])
        );

        $parts = [];
        foreach ($encodedPairs as [$k, $v]) {
            $parts[] = $k . '=' . $v;
        }

        return '?' . implode('&', $parts);
    }

    /**
     * Return true iff $path (raw or 6-pass percent-decoded lowercase) targets /v1/time*.
     *
     * @throws InvalidArgumentException
     */
    public static function isUnsignedRoute(string $path): bool
    {
        $cleanPath = Paymos_GF_Validation::validateApiPath($path);
        $inspection = Paymos_GF_Validation::inspectMultiPassPercent($cleanPath);
        if ($inspection['exceeded']) {
            throw new InvalidArgumentException('API request path contains excessive nested percent-encoding.');
        }

        foreach ($inspection['passes'] as $candidate) {
            if (str_contains($candidate, ';')) {
                throw new InvalidArgumentException('API request path must not contain matrix parameters (";").');
            }
            $normalized = self::normalizeRouteCandidate($candidate);
            if (self::matchesRoutePrefix($normalized, '/v1/time')) {
                return true;
            }
        }

        return false;
    }

    /**
     * Enforce Paymos route-vs-role and environment policy across raw + up to 6 percent-decoded lowercase passes.
     *
     * @param array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string} $keyMeta
     * @throws InvalidArgumentException
     */
    public static function validateKeyForRoute(array $keyMeta, string $path): void
    {
        $cleanPath = Paymos_GF_Validation::validateApiPath($path);
        $inspection = Paymos_GF_Validation::inspectMultiPassPercent($cleanPath);
        if ($inspection['exceeded']) {
            throw new InvalidArgumentException('API request path contains excessive nested percent-encoding.');
        }

        foreach ($inspection['passes'] as $candidate) {
            self::validateSingleRoutePass($keyMeta, $candidate);
        }
    }

    /**
     * Build the exact 5-line canonical Paymos string-to-sign:
     *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
     *
     * @param array<string, mixed>|string|null $query
     * @throws InvalidArgumentException
     */
    public static function buildStringToSign(
        int|string $timestamp,
        string $method,
        string $path,
        array|string|null $query = '',
        ?string $body = null
    ): string {
        $tsStr = self::normalizeSigningTimestamp($timestamp);
        if (preg_match(self::ASCII_METHOD_RE, $method) !== 1) {
            throw new InvalidArgumentException('HTTP method must be a non-empty ASCII alphabetic token.');
        }
        $upperMethod = strtoupper($method);
        $cleanPath = Paymos_GF_Validation::validateApiPath($path);
        $queryStr = self::canonicalizeQuery($query);
        $bodyHash = self::sha256BodyHash($body);

        return $tsStr . "\n" . $upperMethod . "\n" . $cleanPath . "\n" . $queryStr . "\n" . $bodyHash;
    }

    /**
     * Compute canonical Paymos HMAC-SHA256 request signing headers.
     *
     * @param array<string, mixed>|string|null $query
     * @return array{
     *   timestamp:string,
     *   body_hash:string,
     *   string_to_sign:string,
     *   signature:string,
     *   authorization:string,
     *   headers:array{Authorization:string, X-Request-Timestamp:string}
     * }
     * @throws InvalidArgumentException
     */
    public static function signRequest(
        string $apiKey,
        string $apiSecret,
        int|string $timestamp,
        string $method,
        string $path,
        array|string|null $query = '',
        ?string $body = null
    ): array {
        $keyMeta = Paymos_GF_Redactor::validateCredentialPair($apiKey, $apiSecret);
        $tsStr = self::normalizeSigningTimestamp($timestamp);
        if (preg_match(self::ASCII_METHOD_RE, $method) !== 1) {
            throw new InvalidArgumentException('HTTP method must be a non-empty ASCII alphabetic token.');
        }
        $upperMethod = strtoupper($method);
        $cleanPath = Paymos_GF_Validation::validateApiPath($path);
        self::rejectCredentialPrefixInValue($cleanPath, 'Request path');
        self::validateKeyForRoute($keyMeta, $cleanPath);
        $queryStr = self::canonicalizeQuery($query);

        self::rejectActiveSecretInComponent($cleanPath, $apiSecret, 'Request path');
        self::rejectActiveSecretInComponent($queryStr, $apiSecret, 'Query string');

        $bodyHash = self::sha256BodyHash($body);
        $canonical = $tsStr . "\n" . $upperMethod . "\n" . $cleanPath . "\n" . $queryStr . "\n" . $bodyHash;
        $signature = base64_encode(hash_hmac('sha256', $canonical, $apiSecret, true));
        $authorization = Paymos_GF_Catalog::AUTHORIZATION_SCHEME_PREFIX . $apiKey . ':' . $signature;

        return [
            'timestamp'      => $tsStr,
            'body_hash'      => $bodyHash,
            'string_to_sign' => $canonical,
            'signature'      => $signature,
            'authorization'  => $authorization,
            'headers'        => [
                Paymos_GF_Catalog::AUTHORIZATION_HEADER     => $authorization,
                Paymos_GF_Catalog::REQUEST_TIMESTAMP_HEADER => $tsStr,
            ],
        ];
    }

    /**
     * Generate a 36-character lowercase RFC 4122 UUID v4 string.
     */
    public static function generateUuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0F) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3F) | 0x80);
        $hex = bin2hex($bytes);

        return sprintf(
            '%s-%s-%s-%s-%s',
            substr($hex, 0, 8),
            substr($hex, 8, 4),
            substr($hex, 12, 4),
            substr($hex, 16, 4),
            substr($hex, 20, 12)
        );
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function normalizeSigningTimestamp(int|string $timestamp): string
    {
        if (is_int($timestamp)) {
            if ($timestamp <= 0 || $timestamp > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP) {
                throw new InvalidArgumentException(
                    'Request timestamp must be between 1 and ' . Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP . '.'
                );
            }

            return (string) $timestamp;
        }

        if (preg_match(self::CANONICAL_POSITIVE_INT_RE, $timestamp) !== 1 || strlen($timestamp) > 12) {
            throw new InvalidArgumentException('Request timestamp must be a canonical positive Unix integer string.');
        }
        $parsed = (int) $timestamp;
        if ($parsed <= 0 || $parsed > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP) {
            throw new InvalidArgumentException(
                'Request timestamp must be between 1 and ' . Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP . '.'
            );
        }

        return $timestamp;
    }

    private static function normalizeRouteCandidate(string $path): string
    {
        $lowered = strtolower($path);
        if (strlen($lowered) > 1 && str_ends_with($lowered, '/')) {
            $lowered = substr($lowered, 0, -1);
        }

        return $lowered;
    }

    private static function matchesRoutePrefix(string $normalizedLowerPath, string $prefix): bool
    {
        return $normalizedLowerPath === $prefix || str_starts_with($normalizedLowerPath, $prefix . '/');
    }

    /**
     * @param array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string} $keyMeta
     * @throws InvalidArgumentException
     */
    private static function validateSingleRoutePass(array $keyMeta, string $candidatePath): void
    {
        if (str_contains($candidatePath, ';')) {
            throw new InvalidArgumentException('API request path must not contain matrix parameters (";").');
        }
        $normalized = self::normalizeRouteCandidate($candidatePath);

        if (self::matchesRoutePrefix($normalized, '/v1/time')) {
            throw new InvalidArgumentException(
                'GET /v1/time is an unsigned anonymous endpoint and must not be signed with an API key.'
            );
        }

        if (self::matchesRoutePrefix($normalized, '/v1/sandbox')) {
            if ($keyMeta['environment'] !== 'sandbox') {
                throw new InvalidArgumentException(
                    'Sandbox routes (/v1/sandbox/...) require a Sandbox (*_test_*) API key and secret.'
                );
            }
            if (self::matchesRoutePrefix($normalized, '/v1/sandbox/withdrawals')) {
                if ($keyMeta['role'] !== 'payout') {
                    throw new InvalidArgumentException('Sandbox withdrawal routes require a Payout key (rk_test_*).');
                }
            } elseif (
                self::matchesRoutePrefix($normalized, '/v1/sandbox/invoices')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/payment-channels')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/payment-channel-deposits')
                || self::matchesRoutePrefix($normalized, '/v1/sandbox/refunds')
            ) {
                if ($keyMeta['role'] !== 'payment') {
                    throw new InvalidArgumentException(
                        'Sandbox invoice, payment channel, and refund routes require a Payment key (pk_test_*).'
                    );
                }
            }

            return;
        }

        if (
            self::matchesRoutePrefix($normalized, '/v1/balances')
            || self::matchesRoutePrefix($normalized, '/v1/withdrawals')
        ) {
            if ($keyMeta['role'] !== 'payout') {
                throw new InvalidArgumentException(
                    'Balance and withdrawal routes require a Payout key (rk_live_* or rk_test_*).'
                );
            }

            return;
        }

        if (
            self::matchesRoutePrefix($normalized, '/v1/invoices')
            || self::matchesRoutePrefix($normalized, '/v1/payment-channels')
            || self::matchesRoutePrefix($normalized, '/v1/payment-channel-deposits')
            || self::matchesRoutePrefix($normalized, '/v1/refunds')
        ) {
            if ($keyMeta['role'] !== 'payment') {
                throw new InvalidArgumentException(
                    'Invoice, payment channel, and refund routes require a Payment key (pk_live_* or pk_test_*).'
                );
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function rejectCredentialPrefixInValue(string $value, string $label): void
    {
        if ($value === '') {
            return;
        }
        if (Paymos_GF_Redactor::redactSecrets($value) === Paymos_GF_Redactor::REDACTED) {
            throw new InvalidArgumentException(
                "{$label} contains disallowed Paymos credentials or nested escape evasion."
            );
        }
        foreach (Paymos_GF_Redactor::decodeEscapedVariants($value) as $variant) {
            if (Paymos_GF_Redactor::containsControlChar($variant)) {
                throw new InvalidArgumentException("{$label} must not contain control characters.");
            }
            if (Paymos_GF_Redactor::containsAnchoredSecretPrefix($variant)) {
                throw new InvalidArgumentException("{$label} must not contain Paymos credential prefixes.");
            }
        }
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function rejectActiveSecretInComponent(string $component, string $apiSecret, string $label): void
    {
        if ($component === '' || $apiSecret === '') {
            return;
        }
        $encodedUpper = Paymos_GF_Validation::rfc3986Encode($apiSecret);
        $encodedLower = strtolower($encodedUpper);
        if (
            str_contains($component, $apiSecret)
            || str_contains($component, $encodedUpper)
            || str_contains($component, $encodedLower)
        ) {
            throw new InvalidArgumentException("{$label} must not contain the API signing secret.");
        }
        foreach (Paymos_GF_Redactor::decodeEscapedVariants($component) as $variant) {
            if (
                str_contains($variant, $apiSecret)
                || str_contains($variant, $encodedUpper)
                || str_contains($variant, $encodedLower)
            ) {
                throw new InvalidArgumentException("{$label} must not contain an encoded API signing secret.");
            }
        }
    }
}
