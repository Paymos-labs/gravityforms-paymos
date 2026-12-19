<?php

/**
 * Paymos Payments for Gravity Forms — Strict Origin, Hosted Checkout URL, Path & Amount Validation.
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
 * Strict fail-closed validators for:
 * - API base URL (locked to https://api.paymos.io; explicit opt-in loopback ONLY for
 *   http://127.0.0.1:<port>, http://localhost:<port>, http://[::1]:<port>)
 * - Hosted Checkout URL allowlist (https://checkout.paymos.io/invoice/{id} and https://pay.paymos.io/i/{id})
 * - 6-pass percent-decoded API path validator rejecting ';', '%3B', '%253B' matrix params,
 *   traversal, backslashes, controls, and over-encoding
 * - Resource IDs (inv_*, prj_*) and exact minor-unit decimal amount formatting
 */
final class Paymos_GF_Validation
{
    private const CHECKOUT_URL_RE = '/\Ahttps:\/\/(?:checkout\.paymos\.io\/invoice|pay\.paymos\.io\/i)\/([A-Za-z0-9_-]{1,128})\z/';
    private const INVOICE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const PREFIXED_INVOICE_ID_RE = '/\Ainv_[A-Za-z0-9_-]{1,124}\z/';
    private const PREFIXED_PROJECT_ID_RE = '/\Aprj_[A-Za-z0-9_-]{1,124}\z/';
    private const RESOURCE_ID_RE = '/\A[A-Za-z0-9_-]{1,128}\z/';
    private const PRINTABLE_ASCII_PATH_RE = '/\A\/[\x21-\x7E]*\z/';
    private const BAD_PERCENT_ESCAPE_RE = '/%(?![0-9A-Fa-f]{2})/';
    private const ENCODED_FORBIDDEN_PATH_RE = '/%(?:2e|2f|3b|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)/i';
    private const LOOPBACK_HTTP_RE = '/\Ahttp:\/\/(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})\/?\z/';
    private const EMBEDDED_SHORT_KEY_PREFIX_RE = '/(?:^|[^A-Za-z0-9])(?:pk|rk|sk|rs|whsec|wgt)_/i';
    private const NON_NEGATIVE_DECIMAL_RE = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';

    /**
     * Validate and normalize the Paymos Merchant API origin.
     *
     * Locked strictly to https://api.paymos.io. Loopback HTTP is permitted ONLY when
     * $allowInsecureLoopback === true and ONLY for http://127.0.0.1:<port>,
     * http://localhost:<port>, or http://[::1]:<port> (port 1..65535).
     *
     * @throws InvalidArgumentException
     */
    public static function validateApiBaseUrl(
        string $baseUrl = Paymos_GF_Catalog::API_BASE_URL,
        bool $allowInsecureLoopback = false
    ): string {
        if ($baseUrl === '' || strlen($baseUrl) > Paymos_GF_Catalog::MAX_URL_LENGTH) {
            throw new InvalidArgumentException('Paymos API base_url must be https://api.paymos.io.');
        }
        if (
            !self::isAsciiOnly($baseUrl)
            || $baseUrl !== trim($baseUrl)
            || Paymos_GF_Redactor::containsControlChar($baseUrl)
        ) {
            throw new InvalidArgumentException('Paymos API base_url must be printable ASCII without whitespace or controls.');
        }
        if (strpbrk($baseUrl, "?#\\@;") !== false) {
            throw new InvalidArgumentException(
                'Paymos API base_url must not contain userinfo, query, fragment, matrix params, or backslashes.'
            );
        }

        if ($baseUrl === Paymos_GF_Catalog::API_BASE_URL || $baseUrl === (Paymos_GF_Catalog::API_BASE_URL . '/')) {
            return Paymos_GF_Catalog::API_BASE_URL;
        }

        if ($allowInsecureLoopback && preg_match(self::LOOPBACK_HTTP_RE, $baseUrl, $matches) === 1) {
            $host = $matches[1];
            $port = (int) $matches[2];
            if ($port >= 1 && $port <= 65535) {
                return 'http://' . $host . ':' . $port;
            }
        }

        throw new InvalidArgumentException(
            'Untrusted Paymos API base_url rejected: requests are strictly locked to https://api.paymos.io '
            . '(loopback HTTP requires explicit opt-in).'
        );
    }

    /**
     * Iteratively percent-decode a string up to $maxPasses (default 6) rounds, returning
     * ['passes' => list<string>, 'exceeded' => bool].
     *
     * Rejects malformed % escapes and invalid UTF-8 sequences at every pass.
     *
     * @return array{passes:list<string>, exceeded:bool}
     * @throws InvalidArgumentException
     */
    public static function inspectMultiPassPercent(
        string $value,
        int $maxPasses = Paymos_GF_Redactor::MAX_DECODE_PASSES
    ): array {
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('Value must be valid UTF-8.');
        }

        $passes = [$value];
        if (!str_contains($value, '%')) {
            return ['passes' => $passes, 'exceeded' => false];
        }

        $current = $value;
        for ($pass = 0; $pass < $maxPasses; $pass++) {
            if (preg_match(self::BAD_PERCENT_ESCAPE_RE, $current) === 1) {
                throw new InvalidArgumentException('Malformed percent-encoding sequence.');
            }
            $decoded = rawurldecode($current);
            if (preg_match('//u', $decoded) !== 1) {
                throw new InvalidArgumentException('Invalid UTF-8 sequence in percent-encoding.');
            }
            if ($decoded === $current) {
                return ['passes' => $passes, 'exceeded' => false];
            }
            $passes[] = $decoded;
            $current = $decoded;
        }

        if (str_contains($current, '%')) {
            if (preg_match(self::BAD_PERCENT_ESCAPE_RE, $current) === 1) {
                throw new InvalidArgumentException('Malformed percent-encoding sequence.');
            }
            $probe = rawurldecode($current);
            if (preg_match('//u', $probe) !== 1) {
                throw new InvalidArgumentException('Invalid UTF-8 sequence in percent-encoding.');
            }
            if ($probe !== $current) {
                return ['passes' => $passes, 'exceeded' => true];
            }
        }

        return ['passes' => $passes, 'exceeded' => false];
    }

    /**
     * Validate a Paymos API request path against traversal, matrix params (';' / '%3B' / '%253B'),
     * duplicate slashes, backslashes, controls, and over-encoding (> 6 passes).
     *
     * @throws InvalidArgumentException
     */
    public static function validateApiPath(string $path): string
    {
        if (
            $path === ''
            || strlen($path) > Paymos_GF_Catalog::MAX_URL_LENGTH
            || preg_match(self::PRINTABLE_ASCII_PATH_RE, $path) !== 1
            || str_contains($path, '//')
            || strpbrk($path, "?#\\;") !== false
            || preg_match(self::BAD_PERCENT_ESCAPE_RE, $path) === 1
            || preg_match(self::ENCODED_FORBIDDEN_PATH_RE, $path) === 1
        ) {
            throw new InvalidArgumentException(
                'Request path must start with "/" and contain printable ASCII without duplicate slashes, '
                . 'dot traversal, matrix parameters (";"), backslashes, "?", "#", whitespace, or encoded controls.'
            );
        }

        foreach (explode('/', $path) as $segment) {
            if ($segment === '.' || $segment === '..') {
                throw new InvalidArgumentException('Request path must not contain dot traversal segments.');
            }
            $inspection = self::inspectMultiPassPercent($segment);
            if ($inspection['exceeded']) {
                throw new InvalidArgumentException('Request path contains excessive nested percent-encoding.');
            }
            foreach ($inspection['passes'] as $decoded) {
                if (
                    $decoded === '.'
                    || $decoded === '..'
                    || strpbrk($decoded, "/\\?#;") !== false
                    || Paymos_GF_Redactor::containsControlChar($decoded)
                ) {
                    throw new InvalidArgumentException('Request path contains disallowed percent-encoded characters.');
                }
                if (Paymos_GF_Redactor::containsAnchoredSecretPrefix($decoded)) {
                    throw new InvalidArgumentException('Request path must not contain Paymos credential prefixes.');
                }
            }
        }

        $fullInspection = self::inspectMultiPassPercent($path);
        if ($fullInspection['exceeded']) {
            throw new InvalidArgumentException('Request path contains excessive nested percent-encoding.');
        }
        foreach ($fullInspection['passes'] as $decodedPath) {
            if (
                str_contains($decodedPath, '//')
                || strpbrk($decodedPath, "\\?#;") !== false
                || Paymos_GF_Redactor::containsControlChar($decodedPath)
            ) {
                throw new InvalidArgumentException('Request path contains disallowed percent-encoded delimiters.');
            }
            if (Paymos_GF_Redactor::containsAnchoredSecretPrefix($decodedPath)) {
                throw new InvalidArgumentException('Request path must not contain Paymos credential prefixes.');
            }
            foreach (explode('/', $decodedPath) as $seg) {
                if ($seg === '.' || $seg === '..') {
                    throw new InvalidArgumentException('Request path contains percent-encoded dot traversal.');
                }
            }
        }

        return $path;
    }

    /**
     * RFC 3986 percent-encode a UTF-8 string (leaving only unreserved A-Za-z0-9-._~ unescaped).
     *
     * @throws InvalidArgumentException
     */
    public static function rfc3986Encode(string $value): string
    {
        if (preg_match('//u', $value) !== 1) {
            throw new InvalidArgumentException('URI component must be valid UTF-8.');
        }

        return rawurlencode($value);
    }

    /**
     * Validate and RFC 3986-encode a single non-empty API path segment.
     *
     * @throws InvalidArgumentException
     */
    public static function encodePathSegment(string $segment): string
    {
        $clean = trim($segment);
        if (
            $clean === ''
            || $clean === '.'
            || $clean === '..'
            || strpbrk($clean, "/\\?#;") !== false
            || Paymos_GF_Redactor::containsControlChar($clean)
        ) {
            throw new InvalidArgumentException('Path segment contains disallowed characters.');
        }
        if (Paymos_GF_Redactor::containsAnchoredSecretPrefix($clean) || self::containsEmbeddedKeyPrefix($clean)) {
            throw new InvalidArgumentException('Path segment must not contain Paymos credentials.');
        }

        return self::rfc3986Encode($clean);
    }

    /**
     * Strictly validate a Hosted Checkout URL against the exact Paymos allowlist:
     *   - https://checkout.paymos.io/invoice/{id}
     *   - https://pay.paymos.io/i/{id}
     *
     * Rejects uppercase scheme/host, non-HTTPS, ports (including :443), userinfo,
     * query strings, fragments, percent-encoding, traversal, matrix params, whitespace,
     * controls, embedded credentials, and all other hosts.
     *
     * @throws InvalidArgumentException
     */
    public static function validateHostedCheckoutUrl(string $url): string
    {
        if ($url === '' || strlen($url) > Paymos_GF_Catalog::MAX_URL_LENGTH) {
            throw new InvalidArgumentException(
                'Checkout payment_url must match https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id}.'
            );
        }
        if (!self::isAsciiOnly($url) || Paymos_GF_Redactor::containsControlChar($url)) {
            throw new InvalidArgumentException('Checkout payment_url must be printable ASCII without controls.');
        }
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException(
                'Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} '
                . 'or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, percent-encoding, or traversal.'
            );
        }

        self::validateInvoiceId($matches[1]);

        $parsed = parse_url($url);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || !in_array((string) ($parsed['host'] ?? ''), Paymos_GF_Catalog::CHECKOUT_HOSTS, true)
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['port'])
            || isset($parsed['query'])
            || isset($parsed['fragment'])
        ) {
            throw new InvalidArgumentException('Checkout payment_url failed structural Hosted Checkout validation.');
        }

        return $url;
    }

    public static function isValidHostedCheckoutUrl(string $url): bool
    {
        try {
            self::validateHostedCheckoutUrl($url);

            return true;
        } catch (InvalidArgumentException) {
            return false;
        }
    }

    /**
     * Extract the validated invoice ID segment from a verified Hosted Checkout URL.
     *
     * @throws InvalidArgumentException
     */
    public static function extractCheckoutInvoiceId(string $url): string
    {
        self::validateHostedCheckoutUrl($url);
        if (preg_match(self::CHECKOUT_URL_RE, $url, $matches) !== 1) {
            throw new InvalidArgumentException('Checkout payment_url failed invoice ID extraction.');
        }

        return $matches[1];
    }

    /**
     * Build a verified Hosted Checkout URL from a validated invoice ID.
     *
     * @throws InvalidArgumentException
     */
    public static function buildHostedCheckoutUrl(string $invoiceId, bool $short = false): string
    {
        $cleanId = self::validateInvoiceId($invoiceId);
        $prefix = $short ? Paymos_GF_Catalog::PAY_INVOICE_PREFIX : Paymos_GF_Catalog::CHECKOUT_INVOICE_PREFIX;

        return self::validateHostedCheckoutUrl($prefix . $cleanId);
    }

    /**
     * Strictly validate a Paymos invoice resource ID segment (1..128 ASCII [A-Za-z0-9_-], no credentials).
     *
     * @throws InvalidArgumentException
     */
    public static function validateInvoiceId(string $invoiceId): string
    {
        if (preg_match(self::INVOICE_ID_RE, $invoiceId) !== 1) {
            throw new InvalidArgumentException(
                'invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens.'
            );
        }
        if (self::containsEmbeddedKeyPrefix($invoiceId) || Paymos_GF_Redactor::redactSecrets($invoiceId) !== $invoiceId) {
            throw new InvalidArgumentException('invoice_id must never contain Paymos API or webhook keys.');
        }

        return $invoiceId;
    }

    /**
     * Strictly validate a prefixed inv_* invoice identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validatePrefixedInvoiceId(string $invoiceId): string
    {
        $clean = self::validateInvoiceId($invoiceId);
        if (preg_match(self::PREFIXED_INVOICE_ID_RE, $clean) !== 1) {
            throw new InvalidArgumentException('invoice_id must start with "inv_" followed by 1..124 identifier characters.');
        }

        return $clean;
    }

    /**
     * Strictly validate a prefixed prj_* project identifier.
     *
     * @throws InvalidArgumentException
     */
    public static function validateProjectId(string $projectId): string
    {
        if (preg_match(self::PREFIXED_PROJECT_ID_RE, $projectId) !== 1) {
            throw new InvalidArgumentException('project_id must start with "prj_" followed by 1..124 identifier characters.');
        }
        if (self::containsEmbeddedKeyPrefix($projectId) || Paymos_GF_Redactor::redactSecrets($projectId) !== $projectId) {
            throw new InvalidArgumentException('project_id must never contain Paymos credentials.');
        }

        return $projectId;
    }

    /**
     * Strictly validate a generic Paymos resource identifier (withdrawal, refund, channel, deposit).
     *
     * @throws InvalidArgumentException
     */
    public static function validateResourceId(string $id, string $name = 'resource_id'): string
    {
        if (preg_match(self::RESOURCE_ID_RE, $id) !== 1) {
            throw new InvalidArgumentException("Invalid Paymos {$name} format.");
        }
        if (self::containsEmbeddedKeyPrefix($id) || Paymos_GF_Redactor::redactSecrets($id) !== $id) {
            throw new InvalidArgumentException("Paymos {$name} must never contain credentials.");
        }

        return $id;
    }

    /**
     * Return true iff $value is a canonical non-negative decimal string (1..20 integer, 0..18 fractional digits).
     */
    public static function isValidNonNegativeDecimal(mixed $value): bool
    {
        return is_string($value) && preg_match(self::NON_NEGATIVE_DECIMAL_RE, $value) === 1;
    }

    /**
     * Return true iff $value is a canonical strictly positive decimal string.
     */
    public static function isValidPositiveDecimal(mixed $value): bool
    {
        return self::isValidNonNegativeDecimal($value) && preg_match('/[1-9]/', (string) $value) === 1;
    }

    /**
     * Format and validate a strictly positive invoice amount to exact minor units of $currency.
     *
     * Accepts canonical decimal strings or positive integers/floats (rejects bools, leading zeros,
     * excess decimal precision for string inputs, non-finite floats, and unsupported currencies).
     *
     * @throws InvalidArgumentException
     */
    public static function formatAmountForCurrency(mixed $amount, string $currency): string
    {
        $cleanCurrency = strtoupper(trim($currency));
        $minorUnits = Paymos_GF_Catalog::currencyMinorUnits($cleanCurrency);
        if ($minorUnits === null) {
            throw new InvalidArgumentException(
                'Unsupported currency: must be one of the 45 ISO 4217 fiats, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.'
            );
        }

        if (is_bool($amount)) {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float (not bool).');
        }

        if (is_string($amount)) {
            if ($amount === '' || $amount !== trim($amount) || !self::isValidPositiveDecimal($amount)) {
                throw new InvalidArgumentException('Amount must be a strictly positive canonical decimal string.');
            }
            $raw = $amount;
        } elseif (is_int($amount)) {
            if ($amount <= 0) {
                throw new InvalidArgumentException('Amount must be strictly positive.');
            }
            $raw = (string) $amount;
        } elseif (is_float($amount)) {
            if (!is_finite($amount) || $amount <= 0.0 || $amount >= 1e20) {
                throw new InvalidArgumentException('Amount must be a finite strictly positive number.');
            }
            $raw = number_format($amount, $minorUnits, '.', '');
            if (!self::isValidPositiveDecimal($raw)) {
                throw new InvalidArgumentException('Amount rounds to zero for currency precision.');
            }
        } else {
            throw new InvalidArgumentException('Amount must be a numeric string, int, or float.');
        }

        if (str_contains($raw, '.')) {
            [$intPart, $fracPart] = explode('.', $raw, 2);
            if ($minorUnits === 0) {
                if (trim($fracPart, '0') !== '') {
                    throw new InvalidArgumentException("Currency {$cleanCurrency} does not allow fractional minor units.");
                }

                return $intPart;
            }
            if (strlen($fracPart) > $minorUnits) {
                $trimmedFrac = rtrim($fracPart, '0');
                if (strlen($trimmedFrac) > $minorUnits) {
                    throw new InvalidArgumentException("Amount exceeds {$minorUnits} decimal places for {$cleanCurrency}.");
                }
                $fracPart = $trimmedFrac;
            }

            return $intPart . '.' . str_pad($fracPart, $minorUnits, '0', STR_PAD_RIGHT);
        }

        if ($minorUnits === 0) {
            return $raw;
        }

        return $raw . '.' . str_repeat('0', $minorUnits);
    }

    /**
     * Compare two canonical decimal strings for exact mathematical equality (ignoring trailing fractional zeros).
     */
    public static function decimalStringsEqual(string $a, string $b): bool
    {
        if (!self::isValidNonNegativeDecimal($a) || !self::isValidNonNegativeDecimal($b)) {
            return false;
        }

        return self::normalizeDecimal($a) === self::normalizeDecimal($b);
    }

    public static function normalizeDecimal(string $value): string
    {
        if (!str_contains($value, '.')) {
            return $value;
        }
        [$intPart, $fracPart] = explode('.', $value, 2);
        $fracPart = rtrim($fracPart, '0');

        return $fracPart === '' ? $intPart : ($intPart . '.' . $fracPart);
    }

    public static function containsEmbeddedKeyPrefix(string $text): bool
    {
        return preg_match(self::EMBEDDED_SHORT_KEY_PREFIX_RE, $text) === 1;
    }

    public static function isAsciiOnly(string $value): bool
    {
        return preg_match('/\A[\x00-\x7F]*\z/', $value) === 1;
    }
}
