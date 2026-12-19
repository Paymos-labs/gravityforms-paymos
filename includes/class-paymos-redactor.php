<?php

/**
 * Paymos Payments for Gravity Forms — Strictly Linear O(N) Fail-Closed Secret Redactor
 * and Paymos Credential Validator.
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
 * Unified multi-pass O(N) fail-closed secret redactor and Paymos credential validator.
 *
 * Security guarantees:
 * - Strictly linear-time O(N) character scanners with zero regex backtracking.
 * - Defeats Pass-0 prefix blinding by building mapped decode views (raw + up to 6
 *   bounded passes of %XX, \uXXXX / surrogate pairs, unbounded \u{000...HEX}, \xXX,
 *   \/, \", \', control escapes, and double-escaped backslashes) on the unmodified
 *   input, collecting ALL spans across EVERY view, merging, and applying [REDACTED]
 *   once, followed by a fail-closed post-check.
 * - Uses an O(1) length-bounded RFC 9110 CHALLENGE_PARAM_NAMES allowlist before
 *   slicing plus watermark caching so adversarial inputs like ("Basic+foo!+" * N) + '="'
 *   stay strictly O(N) while Base64 '=' / '==' in JSON is still redacted.
 * - Preserves normal English prose (e.g. "Basic authentication failed").
 * - Resumes at $innerStart on rejected quoted auth runs so nested schemes inside
 *   quotes are never skipped.
 * - Handles underscore-preceded secrets, webhook_v1=<64-hex>, truncated or
 *   mismatched-quote v1=, and printable ASCII secrets with #, !, @, $, and literal %XX.
 */
final class Paymos_GF_Redactor
{
    public const REDACTED = '[REDACTED]';
    public const MIN_EXPLICIT_SECRET_LENGTH = 6;
    public const MAX_CREDENTIAL_LENGTH = 256;
    public const MAX_DECODE_PASSES = 6;

    /** @var list<string> */
    public const CREDENTIAL_PREFIXES = [
        'pk_live_',
        'pk_test_',
        'rk_live_',
        'rk_test_',
        'sk_live_',
        'sk_test_',
        'rs_live_',
        'rs_test_',
        'whsec_',
        'wgt_',
    ];

    /**
     * O(1) RFC 9110 authentication challenge parameter allowlist.
     *
     * @var array<string, true>
     */
    public const CHALLENGE_PARAM_NAMES = [
        'realm'             => true,
        'charset'           => true,
        'error'             => true,
        'error_description' => true,
        'error_uri'         => true,
        'scope'             => true,
    ];

    private const MAX_CHALLENGE_PARAM_LEN = 17; // strlen('error_description')

    /** @var array<string, true> */
    private const CREDENTIAL_DELIMITERS = [
        '"'  => true,
        '\'' => true,
        '`'  => true,
        '<'  => true,
        '>'  => true,
        ','  => true,
        ';'  => true,
        '('  => true,
        ')'  => true,
        '['  => true,
        ']'  => true,
        '{'  => true,
        '}'  => true,
        '\\' => true,
        '&'  => true,
    ];

    /** @var array<string, true> */
    private const AUTH_TOKEN_DELIMITERS = self::CREDENTIAL_DELIMITERS;

    /** @var array<string, true> */
    private const AUTH_SEPARATORS = [
        ' '    => true,
        "\t"   => true,
        "\n"   => true,
        "\r"   => true,
        "\x0B" => true,
        "\x0C" => true,
        '+'    => true,
    ];

    /** @var array<string, true> */
    private const V1_WHITESPACE = [
        ' '    => true,
        "\t"   => true,
        "\n"   => true,
        "\r"   => true,
        "\x0B" => true,
        "\x0C" => true,
    ];

    /** @var array<string, true> */
    private const CHALLENGE_NON_VALUE_AFTER_QUOTE = [
        '}'  => true,
        ']'  => true,
        ','  => true,
        ':'  => true,
        ')'  => true,
        ';'  => true,
        '>'  => true,
        '/'  => true,
        '"'  => true,
        '\'' => true,
        ' '  => true,
        "\t" => true,
        "\r" => true,
        "\n" => true,
    ];

    /** @var array<string, string> */
    private const JSON_CONTROL_ESCAPES = [
        'n' => "\n",
        'r' => "\r",
        't' => "\t",
        'b' => "\x08",
        'f' => "\x0C",
    ];

    /** @var array<string, true> */
    private const AUTH_PROSE_STOPWORDS = [
        'authentication' => true,
        'authorization'  => true,
        'basic'          => true,
        'bearer'         => true,
        'credentials'    => true,
        'credential'     => true,
        'token'          => true,
        'tokens'         => true,
        'header'         => true,
        'headers'        => true,
        'scheme'         => true,
        'signature'      => true,
        'signing'        => true,
        'secret'         => true,
        'verification'   => true,
        'digest'         => true,
        'validation'     => true,
        'setup'          => true,
        'mode'           => true,
        'access'         => true,
        'auth'           => true,
        'request'        => true,
        'payload'        => true,
        'mismatch'       => true,
        'missing'        => true,
        'invalid'        => true,
        'required'       => true,
        'failed'         => true,
        'error'          => true,
        'paymos'         => true,
        'expired'        => true,
        'revoked'        => true,
        'refreshed'      => true,
        'format'         => true,
        'type'           => true,
        'prefix'         => true,
        'length'         => true,
        'status'         => true,
    ];

    // -------------------------------------------------------------------------
    // Public control-char, UTF-8, and credential validation helpers
    // -------------------------------------------------------------------------

    /**
     * Return true if the string is invalid UTF-8 or contains C0/DEL/C1 controls
     * or Unicode line/paragraph separators (U+2028/U+2029).
     */
    public static function containsControlChar(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (preg_match('//u', $value) !== 1) {
            return true;
        }
        if (preg_match('/[\x00-\x1F\x7F]/', $value) === 1) {
            return true;
        }
        if (preg_match('/[\x{0080}-\x{009F}\x{2028}\x{2029}]/u', $value) === 1) {
            return true;
        }

        return false;
    }

    /**
     * Return true if the string contains any ASCII/Unicode whitespace or disallowed control char.
     */
    public static function containsWhitespaceOrControl(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }
        if (self::containsControlChar($value)) {
            return true;
        }

        return preg_match('/\s/u', $value) === 1;
    }

    /**
     * Return true if the string contains an anchored Paymos key/secret prefix
     * (start-of-string or preceded by any non-ASCII-alphanumeric character).
     */
    public static function containsAnchoredSecretPrefix(?string $value): bool
    {
        if ($value === null || $value === '') {
            return false;
        }

        return preg_match(
            '/(?:^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)/i',
            $value
        ) === 1;
    }

    /**
     * Strip ANSI CSI/OSC sequences, invalid UTF-8 bytes, and C0/DEL/C1/U+2028/U+2029 controls in O(N) time.
     */
    public static function scrubControlChars(?string $text): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $length = strlen($text);
        $out = '';
        $i = 0;

        while ($i < $length) {
            $b = ord($text[$i]);

            // ANSI CSI (\x1B[...) or OSC (\x1B]...\x07 or \x1B\\)
            if ($b === 0x1B && $i + 1 < $length) {
                $nxt = $text[$i + 1];
                if ($nxt === '[') {
                    $j = $i + 2;
                    while ($j < $length && ord($text[$j]) >= 0x30 && ord($text[$j]) <= 0x3F) {
                        $j++;
                    }
                    while ($j < $length && ord($text[$j]) >= 0x20 && ord($text[$j]) <= 0x2F) {
                        $j++;
                    }
                    if ($j < $length && ord($text[$j]) >= 0x40 && ord($text[$j]) <= 0x7E) {
                        $i = $j + 1;
                        continue;
                    }
                } elseif ($nxt === ']') {
                    $j = $i + 2;
                    while ($j < $length) {
                        $oc = ord($text[$j]);
                        if ($oc === 0x07) {
                            $j++;
                            break;
                        }
                        if ($oc === 0x1B && $j + 1 < $length && $text[$j + 1] === '\\') {
                            $j += 2;
                            break;
                        }
                        $j++;
                    }
                    $i = $j;
                    continue;
                }
            }

            // ASCII fast path
            if ($b < 0x80) {
                if ($b === 0x0D || $b === 0x0A || $b === 0x09) {
                    $out .= ' ';
                } elseif ($b >= 0x20 && $b !== 0x7F) {
                    $out .= $text[$i];
                }
                $i++;
                continue;
            }

            // Valid UTF-8 multi-byte decoding (strict RFC 3629; rejects surrogates & overlongs)
            [$cp, $seqLen] = self::decodeUtf8At($text, $i, $length);
            if ($cp < 0) {
                // Invalid UTF-8 byte or lone surrogate: drop safely
                $i += $seqLen;
                continue;
            }

            if ($cp === 0x2028 || $cp === 0x2029) {
                $out .= ' ';
            } elseif ($cp < 0x80 || $cp > 0x9F) {
                $out .= substr($text, $i, $seqLen);
            }
            $i += $seqLen;
        }

        return $out;
    }

    /**
     * Return a log-safe masked representation of a Paymos key (e.g. "pk_test_****").
     */
    public static function maskKey(?string $key): string
    {
        if ($key === null || trim($key) === '') {
            return '(not configured)';
        }
        if (self::containsControlChar($key)) {
            return '(invalid)';
        }
        $scrubbed = trim(self::scrubControlChars($key));
        if ($scrubbed === '') {
            return '(not configured)';
        }
        foreach (self::CREDENTIAL_PREFIXES as $prefix) {
            if (self::startsWithAsciiCi($scrubbed, 0, $prefix)) {
                return substr($scrubbed, 0, strlen($prefix)) . '****';
            }
        }
        $prefixLen = min(4, strlen($scrubbed));

        return substr($scrubbed, 0, $prefixLen) . '****';
    }

    /**
     * Validate and classify a Paymos Merchant API key using strict lowercase prefixes.
     *
     * Accepts pk_live_*, pk_test_*, rk_live_*, and rk_test_*.
     * Rejects widget keys (wgt_*), uppercase prefixes, whitespace, colons, and controls.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function classifyApiKey(string $apiKey): array
    {
        if ($apiKey === '') {
            throw new InvalidArgumentException('API key is required.');
        }
        if (strlen($apiKey) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API key exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($apiKey)
            || !self::isPrintableAsciiOnly($apiKey)
            || str_contains($apiKey, ':')
        ) {
            throw new InvalidArgumentException(
                'API key must contain printable ASCII characters without ":", whitespace, or controls.'
            );
        }
        if (self::startsWithAsciiCi($apiKey, 0, 'wgt_')) {
            throw new InvalidArgumentException(
                'Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests.'
            );
        }
        if (preg_match('/\A(pk|rk)_(live|test)_([!-9;-~]+)\z/', $apiKey, $matches) !== 1) {
            throw new InvalidArgumentException(
                'API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_.'
            );
        }

        return [
            'role'        => $matches[1] === 'pk' ? 'payment' : 'payout',
            'environment' => $matches[2] === 'live' ? 'live' : 'sandbox',
            'masked_key'  => self::maskKey($apiKey),
        ];
    }

    /**
     * Validate a Paymos Merchant API signing secret (sk_live_* or sk_test_*).
     *
     * @return 'live'|'sandbox'
     * @throws InvalidArgumentException
     */
    public static function validateApiSecret(string $apiSecret): string
    {
        if ($apiSecret === '') {
            throw new InvalidArgumentException('API secret is required.');
        }
        if (strlen($apiSecret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('API secret exceeds maximum allowed length.');
        }
        if (self::containsWhitespaceOrControl($apiSecret) || !self::isPrintableAsciiOnly($apiSecret)) {
            throw new InvalidArgumentException(
                'API secret must contain printable non-whitespace ASCII characters without controls.'
            );
        }
        if (preg_match('/\Ask_(live|test)_([\x21-\x7E]+)\z/', $apiSecret, $matches) !== 1) {
            throw new InvalidArgumentException('API secret must use a strict lowercase prefix: sk_live_ or sk_test_.');
        }

        return $matches[1] === 'live' ? 'live' : 'sandbox';
    }

    /**
     * Validate that api_key and api_secret are valid and belong to the same environment.
     *
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}
     * @throws InvalidArgumentException
     */
    public static function validateCredentialPair(string $apiKey, string $apiSecret): array
    {
        $meta = self::classifyApiKey($apiKey);
        $secretEnv = self::validateApiSecret($apiSecret);
        if ($meta['environment'] !== $secretEnv) {
            throw new InvalidArgumentException(
                'API key and API secret environments must match (live with sk_live_, test with sk_test_).'
            );
        }

        return $meta;
    }

    /**
     * Validate a Paymos webhook signing secret (whsec_<printable-ascii>).
     *
     * @throws InvalidArgumentException
     */
    public static function validateWebhookSecret(string $secret): string
    {
        if ($secret === '') {
            throw new InvalidArgumentException('Webhook secret is required.');
        }
        if (strlen($secret) > self::MAX_CREDENTIAL_LENGTH) {
            throw new InvalidArgumentException('Webhook secret exceeds maximum allowed length.');
        }
        if (
            self::containsWhitespaceOrControl($secret)
            || !self::isPrintableAsciiOnly($secret)
            || preg_match('/\Awhsec_[\x21-\x7E]+\z/', $secret) !== 1
        ) {
            throw new InvalidArgumentException(
                'Webhook secret must match whsec_<printable-ascii> without whitespace or controls.'
            );
        }

        return $secret;
    }

    // -------------------------------------------------------------------------
    // Public redaction & truncation API
    // -------------------------------------------------------------------------

    /**
     * Return bounded multi-pass decoded text variants (raw + up to 6 escape decode passes).
     *
     * @return list<string>
     */
    public static function decodeEscapedVariants(?string $text): array
    {
        if ($text === null || $text === '') {
            return [];
        }
        [$views] = self::buildMappedViews($text);
        $result = [];
        foreach ($views as $view) {
            $result[] = $view['text'];
        }

        return $result;
    }

    /**
     * Redact Paymos credentials, auth tokens, webhook signatures, and explicit secrets in O(N) time.
     *
     * Collects ALL sensitive spans across raw text AND up to 6 bounded shadow-decoded views
     * BEFORE mutating the input, defeating Pass-0 prefix blinding. Fails closed to "[REDACTED]"
     * if deeply nested escape evasion (> 6 passes) or residual sensitive material remains.
     *
     * @param list<string> $explicitSecrets
     */
    public static function redactSecrets(?string $text, array $explicitSecrets = []): string
    {
        if ($text === null || $text === '') {
            return '';
        }

        $expanded = self::expandExplicitSecrets($explicitSecrets);
        [$views, $exceededDepth] = self::buildMappedViews($text);
        if ($exceededDepth) {
            return self::REDACTED;
        }

        $spans = self::collectAllSpansAcrossViews($views, $expanded);
        if ($spans === []) {
            return $text;
        }

        $result = self::applySpans($text, $spans);

        // Fail-closed post-check across mapped decode views of the redacted output
        [$checkViews, $checkExceeded] = self::buildMappedViews($result);
        if ($checkExceeded) {
            return self::REDACTED;
        }
        $residual = self::collectAllSpansAcrossViews($checkViews, $expanded);
        if ($residual !== []) {
            return self::REDACTED;
        }

        return $result;
    }

    /**
     * Redact secrets and strip ANSI/control characters for safe single-line logging.
     *
     * Re-runs redactSecrets() AFTER scrubControlChars() so stripping control bytes,
     * ANSI CSI/OSC sequences, or invalid UTF-8 bytes can never reassemble a split secret.
     *
     * @param list<string> $explicitSecrets
     */
    public static function sanitizeForDisplay(?string $text, array $explicitSecrets = []): string
    {
        $firstPass = self::redactSecrets($text, $explicitSecrets);
        $scrubbed = self::scrubControlChars($firstPass);
        $secondPass = self::redactSecrets($scrubbed, $explicitSecrets);

        return trim(self::scrubControlChars($secondPass));
    }

    /**
     * Redact secrets, scrub controls/invalid UTF-8, and truncate to <= $maxLen Unicode
     * codepoints without splitting "[REDACTED]" or emitting broken UTF-8.
     *
     * @param list<string> $explicitSecrets
     * @throws InvalidArgumentException
     */
    public static function redactAndTruncate(
        ?string $text,
        int $maxLen,
        array $explicitSecrets = [],
        string $ellipsis = '...'
    ): string {
        if ($maxLen < 0) {
            throw new InvalidArgumentException('maxLen must be a non-negative integer.');
        }
        if (preg_match('//u', $ellipsis) !== 1) {
            throw new InvalidArgumentException('ellipsis must be valid UTF-8.');
        }
        if ($maxLen === 0 || $text === null || $text === '') {
            return '';
        }

        $sanitized = self::sanitizeForDisplay($text, $explicitSecrets);
        $charLen = self::utf8Length($sanitized);
        if ($charLen <= $maxLen) {
            return $sanitized;
        }

        $ellipsisLen = self::utf8Length($ellipsis);
        $effEllipsis = $ellipsisLen <= $maxLen ? $ellipsis : '';
        $effEllipsisLen = $effEllipsis !== '' ? $ellipsisLen : 0;
        $cutChars = $maxLen - $effEllipsisLen;

        // Convert character cut boundary to exact byte offset in UTF-8 string
        $prefixStr = self::utf8Substr($sanitized, 0, $cutChars);
        $cutBytes = strlen($prefixStr);

        // Never split a [REDACTED] token at the truncation boundary
        $markerLen = strlen(self::REDACTED);
        $searchPos = 0;
        while (($found = strpos($sanitized, self::REDACTED, $searchPos)) !== false) {
            if ($found >= $cutBytes) {
                break;
            }
            if ($found < $cutBytes && $cutBytes < $found + $markerLen) {
                $cutBytes = $found;
                break;
            }
            $searchPos = $found + $markerLen;
        }

        if ($effEllipsis !== '') {
            while ($cutBytes > 0 && $sanitized[$cutBytes - 1] === ' ') {
                $cutBytes--;
            }
        }

        return substr($sanitized, 0, $cutBytes) . $effEllipsis;
    }

    /**
     * Count Unicode scalar codepoints in valid UTF-8 with or without ext-mbstring.
     */
    public static function utf8Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (function_exists('mb_strlen')) {
            return mb_strlen($value, 'UTF-8');
        }
        $count = 0;
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            if ((ord($value[$i]) & 0xC0) !== 0x80) {
                $count++;
            }
        }

        return $count;
    }

    /**
     * Count UTF-16 code units in valid UTF-8 (matches Paymos API string length limits).
     */
    public static function utf16Length(string $value): int
    {
        if ($value === '') {
            return 0;
        }
        if (function_exists('mb_convert_encoding')) {
            $utf16 = mb_convert_encoding($value, 'UTF-16LE', 'UTF-8');

            return intdiv(strlen($utf16), 2);
        }

        $units = 0;
        $len = strlen($value);
        $i = 0;
        while ($i < $len) {
            [$cp, $seqLen] = self::decodeUtf8At($value, $i, $len);
            $units += ($cp > 0xFFFF) ? 2 : 1;
            $i += $seqLen;
        }

        return $units;
    }

    /**
     * Truncate a valid UTF-8 string strictly by UTF-16 code units (<= $maxUnits)
     * without splitting multi-byte UTF-8 characters or surrogate pairs.
     */
    public static function truncateUtf16(string $value, int $maxUnits): string
    {
        if ($maxUnits <= 0 || $value === '') {
            return '';
        }

        $units = 0;
        $len = strlen($value);
        $i = 0;
        while ($i < $len) {
            [$cp, $seqLen] = self::decodeUtf8At($value, $i, $len);
            if ($cp < 0) {
                $i += $seqLen;
                continue;
            }
            $charUnits = ($cp > 0xFFFF) ? 2 : 1;
            if ($units + $charUnits > $maxUnits) {
                return substr($value, 0, $i);
            }
            $units += $charUnits;
            $i += $seqLen;
        }

        return $value;
    }

    /**
     * UTF-8 safe substring by Unicode codepoint count (works with or without ext-mbstring).
     */
    public static function utf8Substr(string $value, int $start, int $maxChars): string
    {
        if ($maxChars <= 0 || $value === '') {
            return '';
        }
        if (function_exists('mb_substr')) {
            return mb_substr($value, $start, $maxChars, 'UTF-8');
        }

        $len = strlen($value);
        $i = 0;
        $cpIdx = 0;
        $byteStart = $len;
        $byteEnd = $len;

        while ($i < $len) {
            if ($cpIdx === $start) {
                $byteStart = $i;
            }
            if ($cpIdx === $start + $maxChars) {
                $byteEnd = $i;
                break;
            }
            [, $seqLen] = self::decodeUtf8At($value, $i, $len);
            $i += $seqLen;
            $cpIdx++;
        }

        if ($byteStart >= $len) {
            return '';
        }

        return substr($value, $byteStart, $byteEnd - $byteStart);
    }

    // -------------------------------------------------------------------------
    // Multi-pass O(N) escape decoder with exact original byte-offset mapping
    // -------------------------------------------------------------------------

    /**
     * Build raw + up to MAX_DECODE_PASSES (6) mapped views; flag deeply nested evasion (>6 passes).
     *
     * @return array{0:list<array{text:string, starts:list<int>, ends:list<int>}>, 1:bool}
     */
    private static function buildMappedViews(string $text): array
    {
        $length = strlen($text);
        $starts = [];
        $ends = [];
        for ($i = 0; $i < $length; $i++) {
            $starts[] = $i;
            $ends[] = $i + 1;
        }

        $initial = [
            'text'   => $text,
            'starts' => $starts,
            'ends'   => $ends,
        ];
        $views = [$initial];

        if (!str_contains($text, '\\') && !str_contains($text, '%')) {
            return [$views, false];
        }

        $current = $initial;
        for ($pass = 0; $pass < self::MAX_DECODE_PASSES; $pass++) {
            if (!self::hasDecodableEscape($current['text'])) {
                return [$views, false];
            }
            [$next, $changed] = self::decodeOneMappedPass($current);
            if (!$changed || $next['text'] === $current['text']) {
                return [$views, false];
            }
            $views[] = $next;
            $current = $next;
        }

        // Probe a 7th pass to detect deeply nested escape evasion (>6 passes)
        if (self::hasDecodableEscape($current['text'])) {
            [$probe, $probeChanged] = self::decodeOneMappedPass($current);
            if ($probeChanged && $probe['text'] !== $current['text']) {
                return [$views, true];
            }
        }

        return [$views, false];
    }

    /**
     * Parse braced Unicode escape "{000...HEX}" with unbounded leading zeros and <= 6 significant hex digits.
     *
     * @return array{0:int, 1:int}|null [closeBraceIndex, codePoint]
     */
    private static function parseBracedUnicode(string $s, int $braceIdx, int $length): ?array
    {
        if ($braceIdx >= $length || $s[$braceIdx] !== '{') {
            return null;
        }
        $p = $braceIdx + 1;
        $sawZero = false;
        while ($p < $length && $s[$p] === '0') {
            $sawZero = true;
            $p++;
        }
        $sigStart = $p;
        $sigDigits = 0;
        while ($p < $length && $sigDigits < 6 && self::isHexByte(ord($s[$p]))) {
            $p++;
            $sigDigits++;
        }
        if ((!$sawZero && $sigDigits === 0) || $p >= $length || $s[$p] !== '}') {
            return null;
        }
        $cp = $sigDigits === 0 ? 0 : (int) hexdec(substr($s, $sigStart, $sigDigits));
        if ($cp > 0x10FFFF) {
            return null;
        }

        return [$p, $cp];
    }

    private static function hasDecodableEscape(string $s): bool
    {
        $length = strlen($s);
        for ($i = 0; $i < $length; $i++) {
            $ch = $s[$i];
            if ($ch === '%' && self::isValidPercentAt($s, $i, $length)) {
                return true;
            }
            if ($ch === '\\' && $i + 1 < $length) {
                $nxt = $s[$i + 1];
                if ($nxt === '/' || $nxt === '"' || $nxt === '\'' || isset(self::JSON_CONTROL_ESCAPES[$nxt])) {
                    return true;
                }
                if (($nxt === 'x' || $nxt === 'X') && self::isNHexAt($s, $i + 2, 2, $length)) {
                    return true;
                }
                if (
                    $nxt === 'U'
                    && (
                        self::isNHexAt($s, $i + 2, 8, $length)
                        || self::isNHexAt($s, $i + 2, 4, $length)
                        || self::parseBracedUnicode($s, $i + 2, $length) !== null
                    )
                ) {
                    return true;
                }
                if (
                    $nxt === 'u'
                    && (self::isNHexAt($s, $i + 2, 4, $length) || self::parseBracedUnicode($s, $i + 2, $length) !== null)
                ) {
                    return true;
                }
                if ($nxt === '\\' && $i + 2 < $length) {
                    $n2 = $s[$i + 2];
                    if (
                        $n2 === '/' || $n2 === '"' || $n2 === '\''
                        || isset(self::JSON_CONTROL_ESCAPES[$n2])
                    ) {
                        return true;
                    }
                    if (($n2 === 'x' || $n2 === 'X') && self::isNHexAt($s, $i + 3, 2, $length)) {
                        return true;
                    }
                    if (
                        $n2 === 'U'
                        && (
                            self::isNHexAt($s, $i + 3, 8, $length)
                            || self::isNHexAt($s, $i + 3, 4, $length)
                            || self::parseBracedUnicode($s, $i + 3, $length) !== null
                        )
                    ) {
                        return true;
                    }
                    if (
                        $n2 === 'u'
                        && (self::isNHexAt($s, $i + 3, 4, $length) || self::parseBracedUnicode($s, $i + 3, $length) !== null)
                    ) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @return array{0:array{text:string, starts:list<int>, ends:list<int>}, 1:bool}
     */
    private static function decodeOneMappedPass(array $view): array
    {
        $s = $view['text'];
        $inStarts = $view['starts'];
        $inEnds = $view['ends'];
        $length = strlen($s);

        $out = '';
        $outStarts = [];
        $outEnds = [];
        $changed = false;
        $i = 0;

        while ($i < $length) {
            $ch = $s[$i];

            // 1. Double-escaped JSON / hex / Unicode / slash / quote / control escape
            if ($ch === '\\' && $i + 2 < $length && $s[$i + 1] === '\\') {
                $n2 = $s[$i + 2];
                $isDoubleTarget = (
                    $n2 === '/' || $n2 === '"' || $n2 === '\''
                    || isset(self::JSON_CONTROL_ESCAPES[$n2])
                    || (($n2 === 'x' || $n2 === 'X') && self::isNHexAt($s, $i + 3, 2, $length))
                    || ($n2 === 'U' && self::isNHexAt($s, $i + 3, 8, $length))
                    || (
                        ($n2 === 'u' || $n2 === 'U')
                        && (self::isNHexAt($s, $i + 3, 4, $length) || self::parseBracedUnicode($s, $i + 3, $length) !== null)
                    )
                );
                if ($isDoubleTarget) {
                    $out .= '\\';
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 1];
                    $changed = true;
                    $i += 2;
                    continue;
                }
            }

            // 2. Braced Unicode escape \u{000...HEX}
            if ($ch === '\\' && $i + 1 < $length && ($s[$i + 1] === 'u' || $s[$i + 1] === 'U')) {
                $braced = self::parseBracedUnicode($s, $i + 2, $length);
                if ($braced !== null) {
                    [$closeBrace, $cp] = $braced;
                    $emitted = self::encodeCodePoint($cp);
                    $spanStart = $inStarts[$i];
                    $spanEnd = $inEnds[$closeBrace];
                    $emLen = strlen($emitted);
                    $out .= $emitted;
                    for ($k = 0; $k < $emLen; $k++) {
                        $outStarts[] = $spanStart;
                        $outEnds[] = $spanEnd;
                    }
                    $changed = true;
                    $i = $closeBrace + 1;
                    continue;
                }
            }

            // 2b. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
            if (
                $ch === '\\'
                && $i + 1 < $length
                && $s[$i + 1] === 'U'
                && self::isNHexAt($s, $i + 2, 8, $length)
            ) {
                $cp = (int) hexdec(substr($s, $i + 2, 8));
                $emitted = self::encodeCodePoint($cp);
                $spanStart = $inStarts[$i];
                $spanEnd = $inEnds[$i + 9];
                $emLen = strlen($emitted);
                $out .= $emitted;
                for ($k = 0; $k < $emLen; $k++) {
                    $outStarts[] = $spanStart;
                    $outEnds[] = $spanEnd;
                }
                $changed = true;
                $i += 10;
                continue;
            }

            // 3. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
            if (
                $ch === '\\'
                && $i + 1 < $length
                && ($s[$i + 1] === 'u' || $s[$i + 1] === 'U')
                && self::isNHexAt($s, $i + 2, 4, $length)
            ) {
                $codeUnit = (int) hexdec(substr($s, $i + 2, 4));
                if (
                    $codeUnit >= 0xD800
                    && $codeUnit <= 0xDBFF
                    && $i + 11 < $length
                    && $s[$i + 6] === '\\'
                    && ($s[$i + 7] === 'u' || $s[$i + 7] === 'U')
                    && self::isNHexAt($s, $i + 8, 4, $length)
                ) {
                    $lowUnit = (int) hexdec(substr($s, $i + 8, 4));
                    if ($lowUnit >= 0xDC00 && $lowUnit <= 0xDFFF) {
                        $combined = 0x10000 + (($codeUnit - 0xD800) << 10) + ($lowUnit - 0xDC00);
                        $emitted = self::encodeCodePoint($combined);
                        $spanStart = $inStarts[$i];
                        $spanEnd = $inEnds[$i + 11];
                        $emLen = strlen($emitted);
                        $out .= $emitted;
                        for ($k = 0; $k < $emLen; $k++) {
                            $outStarts[] = $spanStart;
                            $outEnds[] = $spanEnd;
                        }
                        $changed = true;
                        $i += 12;
                        continue;
                    }
                }
                $emitted = self::encodeCodePoint($codeUnit);
                $spanStart = $inStarts[$i];
                $spanEnd = $inEnds[$i + 5];
                $emLen = strlen($emitted);
                $out .= $emitted;
                for ($k = 0; $k < $emLen; $k++) {
                    $outStarts[] = $spanStart;
                    $outEnds[] = $spanEnd;
                }
                $changed = true;
                $i += 6;
                continue;
            }

            // 4. 2-hex escape \xXX
            if (
                $ch === '\\'
                && $i + 1 < $length
                && ($s[$i + 1] === 'x' || $s[$i + 1] === 'X')
                && self::isNHexAt($s, $i + 2, 2, $length)
            ) {
                $cp = (int) hexdec(substr($s, $i + 2, 2));
                $emitted = self::encodeCodePoint($cp);
                $spanStart = $inStarts[$i];
                $spanEnd = $inEnds[$i + 3];
                $emLen = strlen($emitted);
                $out .= $emitted;
                for ($k = 0; $k < $emLen; $k++) {
                    $outStarts[] = $spanStart;
                    $outEnds[] = $spanEnd;
                }
                $changed = true;
                $i += 4;
                continue;
            }

            // 5. JSON escaped slash \/, escaped quotes \" / \', and single-char control escapes
            if ($ch === '\\' && $i + 1 < $length) {
                $nxt = $s[$i + 1];
                if ($nxt === '/' || $nxt === '"' || $nxt === '\'') {
                    $out .= $nxt;
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 1];
                    $changed = true;
                    $i += 2;
                    continue;
                }
                if (isset(self::JSON_CONTROL_ESCAPES[$nxt])) {
                    $out .= self::JSON_CONTROL_ESCAPES[$nxt];
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 1];
                    $changed = true;
                    $i += 2;
                    continue;
                }
            }

            // 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
            if ($ch === '%' && self::isValidPercentAt($s, $i, $length)) {
                $byteVal = (self::hexValue($s[$i + 1]) << 4) | self::hexValue($s[$i + 2]);
                if ($byteVal < 0x80) {
                    $out .= chr($byteVal);
                    $outStarts[] = $inStarts[$i];
                    $outEnds[] = $inEnds[$i + 2];
                    $changed = true;
                    $i += 3;
                } else {
                    $runStart = $i;
                    $rawBytes = '';
                    while ($i < $length && self::isValidPercentAt($s, $i, $length)) {
                        $b = (self::hexValue($s[$i + 1]) << 4) | self::hexValue($s[$i + 2]);
                        if ($b < 0x80) {
                            break;
                        }
                        $rawBytes .= chr($b);
                        $i += 3;
                    }
                    $decodedRun = self::sanitizeUtf8Bytes($rawBytes);
                    $spanStart = $inStarts[$runStart];
                    $spanEnd = $inEnds[$i - 1];
                    $runLen = strlen($decodedRun);
                    $out .= $decodedRun;
                    for ($k = 0; $k < $runLen; $k++) {
                        $outStarts[] = $spanStart;
                        $outEnds[] = $spanEnd;
                    }
                    $changed = true;
                }
                continue;
            }

            $out .= $ch;
            $outStarts[] = $inStarts[$i];
            $outEnds[] = $inEnds[$i];
            $i++;
        }

        return [
            [
                'text'   => $out,
                'starts' => $outStarts,
                'ends'   => $outEnds,
            ],
            $changed,
        ];
    }

    // -------------------------------------------------------------------------
    // Strictly O(N) span collectors (executed uniformly over every mapped view)
    // -------------------------------------------------------------------------

    /**
     * @param list<array{text:string, starts:list<int>, ends:list<int>}> $views
     * @param list<string>                                              $expandedSecrets
     * @return list<array{0:int, 1:int}>
     */
    private static function collectAllSpansAcrossViews(array $views, array $expandedSecrets): array
    {
        $spans = [];
        foreach ($views as $view) {
            self::collectExplicitSecretSpans($view, $expandedSecrets, $spans);
            self::collectAuthSchemeSpans($view, $spans);
            self::collectV1HexSpans($view, $spans);
            self::collectCredentialPrefixSpans($view, $spans);
        }

        return $spans;
    }

    /**
     * Expand explicit secrets (>= 6 chars) across raw, JSON, URL, double-URL, and Base64 variants.
     *
     * @param list<string> $secrets
     * @return list<string>
     */
    private static function expandExplicitSecrets(array $secrets): array
    {
        $variants = [];
        $redactedUpper = strtoupper(self::REDACTED);

        $add = static function (?string $candidate) use (&$variants, $redactedUpper): void {
            if ($candidate === null || strlen($candidate) < self::MIN_EXPLICIT_SECRET_LENGTH) {
                return;
            }
            if (str_contains($redactedUpper, strtoupper($candidate))) {
                return;
            }
            $variants[$candidate] = true;
        };

        $expandOne = static function (string $base) use ($add, $redactedUpper): void {
            if (strlen($base) < self::MIN_EXPLICIT_SECRET_LENGTH || str_contains($redactedUpper, strtoupper($base))) {
                return;
            }
            $add($base);

            $jsonUtf8 = json_encode($base, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if (is_string($jsonUtf8) && strlen($jsonUtf8) >= 2) {
                $inner = substr($jsonUtf8, 1, -1);
                $add($inner);
                if (str_contains($inner, '/')) {
                    $add(str_replace('/', '\\/', $inner));
                }
            }
            $jsonAscii = json_encode($base);
            if (is_string($jsonAscii) && strlen($jsonAscii) >= 2) {
                $add(substr($jsonAscii, 1, -1));
            }
            if (str_contains($base, '/')) {
                $add(str_replace('/', '\\/', $base));
            }

            $pct = rawurlencode($base);
            $pctLower = preg_replace_callback(
                '/%[0-9A-F]{2}/',
                static fn(array $m): string => strtolower($m[0]),
                $pct
            ) ?? $pct;
            $add($pct);
            $add($pctLower);
            $add(rawurlencode($pct));

            $formPct = urlencode($base);
            if ($formPct !== $pct) {
                $add($formPct);
                $formPctLower = preg_replace_callback(
                    '/%[0-9A-F]{2}/',
                    static fn(array $m): string => strtolower($m[0]),
                    $formPct
                ) ?? $formPct;
                $add($formPctLower);
            }

            $b64 = base64_encode($base);
            $add($b64);
            $b64Url = rtrim(strtr($b64, '+/', '-_'), '=');
            $add($b64Url);
        };

        foreach ($secrets as $item) {
            if (!is_string($item) || $item === '') {
                continue;
            }
            $expandOne($item);
            $trimmed = trim($item);
            if ($trimmed !== $item) {
                $expandOne($trimmed);
            }
        }

        $list = array_keys($variants);
        usort($list, static fn(string $a, string $b): int => strlen($b) <=> strlen($a));

        return $list;
    }

    /**
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<string>                                        $expandedSecrets
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectExplicitSecretSpans(array $view, array $expandedSecrets, array &$outSpans): void
    {
        if ($expandedSecrets === []) {
            return;
        }
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $sLen = strlen($s);

        foreach ($expandedSecrets as $variant) {
            $vLen = strlen($variant);
            if ($vLen === 0 || $vLen > $sLen) {
                continue;
            }
            $pos = 0;
            while ($pos <= $sLen - $vLen) {
                $idx = strpos($s, $variant, $pos);
                if ($idx === false) {
                    break;
                }
                $outSpans[] = [$os[$idx], $oe[$idx + $vLen - 1]];
                $pos = $idx + $vLen;
            }
        }
    }

    /**
     * Zero-slice O(1) check for RFC 9110 auth challenge parameters without Base64 false skips.
     * Inspects at most MAX_CHALLENGE_PARAM_LEN + 1 (18) bytes to guarantee strict O(1) cost.
     */
    private static function isRfc9110ChallengeParamAt(string $s, int $tokStart, int $coreEnd, int $length): bool
    {
        $limit = min($coreEnd, $tokStart + self::MAX_CHALLENGE_PARAM_LEN + 1);
        $eqIdx = -1;
        for ($p = $tokStart; $p < $limit; $p++) {
            if ($s[$p] === '=') {
                $eqIdx = $p;
                break;
            }
        }
        if ($eqIdx <= $tokStart) {
            return false;
        }
        // Base64 "==" padding is never an RFC 9110 challenge parameter
        if ($eqIdx + 1 < $length && $s[$eqIdx + 1] === '=') {
            return false;
        }
        if ($eqIdx + 1 === $coreEnd) {
            if ($coreEnd >= $length) {
                return false;
            }
            $delim = $s[$coreEnd];
            if ($delim === '\\') {
                if ($coreEnd + 1 >= $length || ($s[$coreEnd + 1] !== '"' && $s[$coreEnd + 1] !== '\'')) {
                    return false;
                }
                if (
                    $coreEnd + 2 >= $length
                    || isset(self::CHALLENGE_NON_VALUE_AFTER_QUOTE[$s[$coreEnd + 2]])
                ) {
                    return false;
                }
            } elseif ($delim === '"' || $delim === '\'') {
                // Closing JSON/HTML/structural quote after trailing '=' (e.g. {"Authorization":"Basic dXNlcg="} or <div auth="Basic realm=">)
                if ($coreEnd + 1 >= $length || isset(self::CHALLENGE_NON_VALUE_AFTER_QUOTE[$s[$coreEnd + 1]])) {
                    return false;
                }
            } else {
                return false;
            }
        }

        $paramName = strtolower(substr($s, $tokStart, $eqIdx - $tokStart));

        return isset(self::CHALLENGE_PARAM_NAMES[$paramName]);
    }

    /**
     * Scan HMAC-SHA256, Bearer, Basic, and Token credentials in strictly linear O(N) time.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectAuthSchemeSpans(array $view, array &$outSpans): void
    {
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);
        $redactedLen = strlen(self::REDACTED);
        $i = 0;

        // Watermark cache over maximal contiguous token runs guarantees strict O(N) even on
        // adversarial inputs such as str_repeat('Basic+foo!+', N) . '="' or str_repeat('Token+foo+', N) . '!'.
        $cachedRunStart = -1;
        $cachedRunEnd = -1;
        $cachedCoreEnd = -1;
        $cachedBasicLastBad = -2;
        $cachedBasicCheckedFrom = -1;

        while ($i < $length) {
            $c0 = $s[$i];
            if (
                $c0 !== 'h' && $c0 !== 'H'
                && $c0 !== 'b' && $c0 !== 'B'
                && $c0 !== 't' && $c0 !== 'T'
            ) {
                $i++;
                continue;
            }
            if ($i > 0 && (self::isAsciiAlnum($s[$i - 1]) || $s[$i - 1] === '_')) {
                $i++;
                continue;
            }

            $matched = self::matchAuthSchemeAt($s, $i);
            if ($matched === null) {
                $i++;
                continue;
            }
            [$scheme, $schemeLen] = $matched;

            $wsStart = $i + $schemeLen;
            $wsEnd = $wsStart;
            while (
                $wsEnd < $length
                && (isset(self::AUTH_SEPARATORS[$s[$wsEnd]]) || $s[$wsEnd] === ':')
            ) {
                $wsEnd++;
            }

            if ($wsEnd === $wsStart || $wsEnd >= $length) {
                $i = max($wsEnd, $i + 1);
                continue;
            }

            $quoted = ($s[$wsEnd] === '"' || $s[$wsEnd] === '\'');
            $innerStart = $quoted ? $wsEnd + 1 : $wsEnd;
            if ($innerStart >= $length) {
                $i = max($wsEnd, $i + 1);
                continue;
            }

            if (self::isAdjacentAuthScheme($s, $innerStart, $length)) {
                $i = $innerStart;
                continue;
            }

            if ($cachedRunStart <= $innerStart && $innerStart < $cachedRunEnd) {
                $tokEnd = $cachedRunEnd;
                $coreEnd = $cachedCoreEnd;
            } else {
                $tokEnd = $innerStart;
                while ($tokEnd < $length) {
                    if (
                        $tokEnd + $redactedLen <= $length
                        && substr_compare($s, self::REDACTED, $tokEnd, $redactedLen) === 0
                    ) {
                        $tokEnd += $redactedLen;
                    } elseif (self::isAuthTokenChar($s[$tokEnd])) {
                        $tokEnd++;
                    } elseif ($s[$tokEnd] === '\\' && $tokEnd + 1 < $length && $s[$tokEnd + 1] === '/') {
                        $tokEnd += 2;
                    } else {
                        break;
                    }
                }

                $coreEnd = $tokEnd;
                if (
                    $coreEnd > $innerStart
                    && (
                        $tokEnd === $length
                        || self::isAsciiWhitespace($s[$tokEnd])
                        || isset(self::AUTH_TOKEN_DELIMITERS[$s[$tokEnd]])
                    )
                ) {
                    while ($coreEnd > $innerStart && $s[$coreEnd - 1] === '.') {
                        $coreEnd--;
                    }
                }

                $cachedRunStart = $innerStart;
                $cachedRunEnd = $tokEnd;
                $cachedCoreEnd = $coreEnd;
                $cachedBasicLastBad = -2;
                $cachedBasicCheckedFrom = $coreEnd;
            }

            if ($coreEnd > $innerStart) {
                if (!$quoted && self::isRfc9110ChallengeParamAt($s, $innerStart, $coreEnd, $length)) {
                    $i = max($wsEnd, $i + 1);
                    continue;
                }

                if ($scheme === 'basic') {
                    if ($cachedBasicLastBad === -2) {
                        $foundBad = -1;
                        for ($idx = $coreEnd - 1; $idx >= $innerStart; $idx--) {
                            if (!self::isBasicTokenChar($s[$idx])) {
                                $foundBad = $idx;
                                break;
                            }
                        }
                        $cachedBasicLastBad = $foundBad;
                        $cachedBasicCheckedFrom = $foundBad === -1 ? $innerStart : $foundBad;
                    } elseif ($cachedBasicLastBad === -1 && $innerStart < $cachedBasicCheckedFrom) {
                        for ($idx = $cachedBasicCheckedFrom - 1; $idx >= $innerStart; $idx--) {
                            if (!self::isBasicTokenChar($s[$idx])) {
                                $cachedBasicLastBad = $idx;
                                break;
                            }
                        }
                        $cachedBasicCheckedFrom = $innerStart;
                    }

                    if ($cachedBasicLastBad >= $innerStart) {
                        // On a rejected quoted run (e.g. Basic "foo!+Bearer+eyJ..."),
                        // resume at $innerStart so nested schemes inside are scanned.
                        $i = $quoted ? $innerStart : max($wsEnd, $i + 1);
                        continue;
                    }

                    $token = substr($s, $innerStart, $coreEnd - $innerStart);
                    $shouldRedact = self::looksLikeBasicToken($token);
                } elseif ($scheme === 'hmac') {
                    $token = substr($s, $innerStart, $coreEnd - $innerStart);
                    $shouldRedact = !self::isRedactedPlaceholderToken($token)
                        && !self::isAuthProseWord($token)
                        && (str_contains($token, ':') || strlen($token) >= 6);
                } else {
                    $token = substr($s, $innerStart, $coreEnd - $innerStart);
                    $shouldRedact = self::looksLikeTokenCredential($token);
                }

                if ($shouldRedact) {
                    $outSpans[] = [$os[$innerStart], $oe[$coreEnd - 1]];
                    $i = ($quoted && $tokEnd < $length && $s[$tokEnd] === $s[$wsEnd])
                        ? $tokEnd + 1
                        : $tokEnd;
                    continue;
                }
            }

            $i = $quoted ? $innerStart : max($wsEnd, $i + 1);
        }
    }

    /**
     * Scan unbounded v1=<16+ hex> (including webhook_v1=<64-hex> and quoted/truncated/mismatched-quote v1=).
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectV1HexSpans(array $view, array &$outSpans): void
    {
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);
        if ($length < 19) {
            return;
        }

        $i = 0;
        while ($i <= $length - 3) {
            $c0 = $s[$i];
            if (($c0 !== 'v' && $c0 !== 'V') || $s[$i + 1] !== '1') {
                $i++;
                continue;
            }
            if ($i > 0 && self::isAsciiAlnum($s[$i - 1])) {
                $i++;
                continue;
            }
            $p = $i + 2;
            while ($p < $length && isset(self::V1_WHITESPACE[$s[$p]])) {
                $p++;
            }
            if ($p >= $length || $s[$p] !== '=') {
                $i += 2;
                continue;
            }
            $p++;
            while ($p < $length && isset(self::V1_WHITESPACE[$s[$p]])) {
                $p++;
            }
            $quoted = ($p < $length && ($s[$p] === '"' || $s[$p] === '\''));
            $quoteChar = $quoted ? $s[$p] : '';
            if ($quoted) {
                $p++;
            }
            $hexStart = $p;
            while ($p < $length && self::isHexByte(ord($s[$p]))) {
                $p++;
            }
            $hexLen = $p - $hexStart;
            $rightOk = ($hexLen >= 64) || ($p === $length) || !self::isAsciiAlnum($s[$p]);
            if ($hexLen >= 16 && $rightOk) {
                $outSpans[] = [$os[$hexStart], $oe[$p - 1]];
                $i = ($quoted && $p < $length && $s[$p] === $quoteChar) ? $p + 1 : $p;
            } else {
                $i = $quoted ? $hexStart : max($p, $i + 2);
            }
        }
    }

    /**
     * Scan Paymos credential prefixes including #, !, @, $, and literal %XX in O(N) time.
     *
     * @param array{text:string, starts:list<int>, ends:list<int>} $view
     * @param list<array{0:int, 1:int}>                           $outSpans
     */
    private static function collectCredentialPrefixSpans(array $view, array &$outSpans): void
    {
        $s = $view['text'];
        $os = $view['starts'];
        $oe = $view['ends'];
        $length = strlen($s);
        if ($length < 5) {
            return;
        }

        $i = 0;
        while ($i < $length) {
            $c0 = $s[$i];
            if (
                $c0 !== 'p' && $c0 !== 'P'
                && $c0 !== 'r' && $c0 !== 'R'
                && $c0 !== 's' && $c0 !== 'S'
                && $c0 !== 'w' && $c0 !== 'W'
            ) {
                $i++;
                continue;
            }
            if ($i > 0 && self::isAsciiAlnum($s[$i - 1])) {
                $i++;
                continue;
            }
            $matchedPrefix = self::matchPrefixAt($s, $i);
            if ($matchedPrefix === null) {
                $i++;
                continue;
            }

            $bodyStart = $i + strlen($matchedPrefix);
            $bodyEnd = $bodyStart;
            while ($bodyEnd < $length) {
                $ch = $s[$bodyEnd];
                if ($ch === '%') {
                    if (self::isValidPercentAt($s, $bodyEnd, $length)) {
                        $decodedByte = (self::hexValue($s[$bodyEnd + 1]) << 4) | self::hexValue($s[$bodyEnd + 2]);
                        if (
                            $decodedByte <= 0x20
                            || $decodedByte === 0x7F
                            || ($decodedByte < 0x80 && isset(self::CREDENTIAL_DELIMITERS[chr($decodedByte)]))
                        ) {
                            break;
                        }
                        $bodyEnd += 3;
                        continue;
                    }
                    $bodyEnd++;
                } elseif (self::isCredentialBodyChar($ch)) {
                    $bodyEnd++;
                } elseif ($ch === '\\' && $bodyEnd + 1 < $length && $s[$bodyEnd + 1] === '/') {
                    $bodyEnd += 2;
                } else {
                    break;
                }
            }

            $coreEnd = $bodyEnd;
            if (
                $coreEnd > $bodyStart
                && (
                    $bodyEnd === $length
                    || self::isAsciiWhitespace($s[$bodyEnd])
                    || isset(self::CREDENTIAL_DELIMITERS[$s[$bodyEnd]])
                )
            ) {
                while ($coreEnd > $bodyStart && $s[$coreEnd - 1] === '.') {
                    $coreEnd--;
                }
            }

            // Preserve masked keys such as pk_test_****
            $starsStart = $coreEnd;
            while ($starsStart > $bodyStart && $s[$starsStart - 1] === '*') {
                $starsStart--;
            }
            if ($starsStart === $bodyStart) {
                $i = max($bodyEnd, $bodyStart);
                continue;
            }

            $outSpans[] = [$os[$i], $oe[$coreEnd - 1]];
            $i = $bodyEnd;
        }
    }

    /**
     * @param list<array{0:int, 1:int}> $spans
     * @return list<array{0:int, 1:int}>
     */
    private static function mergeSpans(array $spans, int $textLen): array
    {
        $valid = [];
        foreach ($spans as [$start, $end]) {
            if ($start >= 0 && $start < $end && $end <= $textLen) {
                $valid[] = [$start, $end];
            }
        }
        if (count($valid) <= 1) {
            return $valid;
        }
        usort($valid, static fn(array $a, array $b): int => ($a[0] <=> $b[0]) ?: ($a[1] <=> $b[1]));

        $merged = [$valid[0]];
        $count = count($valid);
        for ($i = 1; $i < $count; $i++) {
            [$start, $end] = $valid[$i];
            $lastIdx = count($merged) - 1;
            if ($start <= $merged[$lastIdx][1]) {
                if ($end > $merged[$lastIdx][1]) {
                    $merged[$lastIdx][1] = $end;
                }
            } else {
                $merged[] = [$start, $end];
            }
        }

        return $merged;
    }

    /**
     * @param list<array{0:int, 1:int}> $spans
     */
    private static function applySpans(string $text, array $spans): string
    {
        $merged = self::mergeSpans($spans, strlen($text));
        if ($merged === []) {
            return $text;
        }
        $parts = [];
        $cursor = 0;
        foreach ($merged as [$start, $end]) {
            if ($start > $cursor) {
                $parts[] = substr($text, $cursor, $start - $cursor);
            }
            $parts[] = self::REDACTED;
            $cursor = $end;
        }
        if ($cursor < strlen($text)) {
            $parts[] = substr($text, $cursor);
        }

        return implode('', $parts);
    }

    // -------------------------------------------------------------------------
    // Primitive ASCII / UTF-8 / token helpers
    // -------------------------------------------------------------------------

    private static function isHexByte(int $code): bool
    {
        return ($code >= 0x30 && $code <= 0x39)
            || ($code >= 0x41 && $code <= 0x46)
            || ($code >= 0x61 && $code <= 0x66);
    }

    private static function hexValue(string $ch): int
    {
        $code = ord($ch);
        if ($code >= 0x30 && $code <= 0x39) {
            return $code - 0x30;
        }
        if ($code >= 0x41 && $code <= 0x46) {
            return $code - 0x41 + 10;
        }
        if ($code >= 0x61 && $code <= 0x66) {
            return $code - 0x61 + 10;
        }

        return -1;
    }

    private static function isAsciiAlnum(string $ch): bool
    {
        $code = ord($ch);

        return ($code >= 0x30 && $code <= 0x39)
            || ($code >= 0x41 && $code <= 0x5A)
            || ($code >= 0x61 && $code <= 0x7A);
    }

    private static function isAsciiLower(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x61 && $code <= 0x7A;
    }

    private static function isAsciiUpper(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x41 && $code <= 0x5A;
    }

    private static function isAsciiDigit(string $ch): bool
    {
        $code = ord($ch);

        return $code >= 0x30 && $code <= 0x39;
    }

    private static function isAsciiWhitespace(string $ch): bool
    {
        return $ch === ' ' || $ch === "\t" || $ch === "\n" || $ch === "\r" || $ch === "\x0B" || $ch === "\x0C";
    }

    private static function isPrintableAsciiOnly(string $value): bool
    {
        $len = strlen($value);
        for ($i = 0; $i < $len; $i++) {
            $code = ord($value[$i]);
            if ($code < 0x21 || $code > 0x7E) {
                return false;
            }
        }

        return true;
    }

    private static function startsWithAsciiCi(string $text, int $offset, string $targetLower): bool
    {
        $tLen = strlen($targetLower);
        if ($offset < 0 || $offset + $tLen > strlen($text)) {
            return false;
        }
        for ($k = 0; $k < $tLen; $k++) {
            $c = ord($text[$offset + $k]);
            if ($c >= 0x41 && $c <= 0x5A) {
                $c += 0x20;
            }
            if ($c !== ord($targetLower[$k])) {
                return false;
            }
        }

        return true;
    }

    private static function isValidPercentAt(string $s, int $i, int $length): bool
    {
        return $i + 2 < $length
            && $s[$i] === '%'
            && self::isHexByte(ord($s[$i + 1]))
            && self::isHexByte(ord($s[$i + 2]));
    }

    private static function isNHexAt(string $s, int $start, int $count, int $length): bool
    {
        if ($start + $count > $length) {
            return false;
        }
        for ($k = $start; $k < $start + $count; $k++) {
            if (!self::isHexByte(ord($s[$k]))) {
                return false;
            }
        }

        return true;
    }

    private static function isCredentialBodyChar(string $ch): bool
    {
        $code = ord($ch);
        if ($code <= 0x20 || $code >= 0x7F) {
            return false;
        }

        return !isset(self::CREDENTIAL_DELIMITERS[$ch]);
    }

    private static function isAuthTokenChar(string $ch): bool
    {
        $code = ord($ch);
        if ($code <= 0x20 || $code >= 0x7F) {
            return false;
        }

        return !isset(self::AUTH_TOKEN_DELIMITERS[$ch]);
    }

    private static function isBasicTokenChar(string $ch): bool
    {
        return self::isAsciiUpper($ch)
            || self::isAsciiLower($ch)
            || self::isAsciiDigit($ch)
            || $ch === '+' || $ch === '/' || $ch === '=' || $ch === ':' || $ch === '-' || $ch === '_';
    }

    private static function matchPrefixAt(string $text, int $offset): ?string
    {
        $c0 = $text[$offset];
        if ($c0 === 'p' || $c0 === 'P') {
            if (self::startsWithAsciiCi($text, $offset, 'pk_live_')) {
                return 'pk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'pk_test_')) {
                return 'pk_test_';
            }

            return null;
        }
        if ($c0 === 'r' || $c0 === 'R') {
            if (self::startsWithAsciiCi($text, $offset, 'rk_live_')) {
                return 'rk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rk_test_')) {
                return 'rk_test_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rs_live_')) {
                return 'rs_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'rs_test_')) {
                return 'rs_test_';
            }

            return null;
        }
        if ($c0 === 's' || $c0 === 'S') {
            if (self::startsWithAsciiCi($text, $offset, 'sk_live_')) {
                return 'sk_live_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'sk_test_')) {
                return 'sk_test_';
            }

            return null;
        }
        if ($c0 === 'w' || $c0 === 'W') {
            if (self::startsWithAsciiCi($text, $offset, 'whsec_')) {
                return 'whsec_';
            }
            if (self::startsWithAsciiCi($text, $offset, 'wgt_')) {
                return 'wgt_';
            }

            return null;
        }

        return null;
    }

    /**
     * @return array{0:string, 1:int}|null
     */
    private static function matchAuthSchemeAt(string $s, int $offset): ?array
    {
        $c0 = $s[$offset];
        if ($c0 === 'b' || $c0 === 'B') {
            if (self::startsWithAsciiCi($s, $offset, 'bearer')) {
                return ['bearer', 6];
            }
            if (self::startsWithAsciiCi($s, $offset, 'basic')) {
                return ['basic', 5];
            }

            return null;
        }
        if ($c0 === 't' || $c0 === 'T') {
            if (self::startsWithAsciiCi($s, $offset, 'token')) {
                return ['token', 5];
            }

            return null;
        }
        if ($c0 === 'h' || $c0 === 'H') {
            if (self::startsWithAsciiCi($s, $offset, 'hmac-sha256')) {
                return ['hmac', 11];
            }

            return null;
        }

        return null;
    }

    private static function isAdjacentAuthScheme(string $s, int $pos, int $length): bool
    {
        $matched = self::matchAuthSchemeAt($s, $pos);
        if ($matched === null) {
            return false;
        }
        $after = $pos + $matched[1];
        if ($after >= $length) {
            return true;
        }
        $ch = $s[$after];

        return isset(self::AUTH_SEPARATORS[$ch])
            || $ch === ':'
            || !self::isAuthTokenChar($ch);
    }

    private static function isRedactedPlaceholderToken(string $token): bool
    {
        return $token === self::REDACTED || $token === (self::REDACTED . '.');
    }

    private static function isAuthProseWord(string $token): bool
    {
        $len = strlen($token);
        if ($len === 0) {
            return false;
        }
        $allLower = true;
        $allUpper = true;
        $isTitle = self::isAsciiUpper($token[0]);
        for ($i = 0; $i < $len; $i++) {
            $ch = $token[$i];
            if (self::isAsciiLower($ch)) {
                $allUpper = false;
            } elseif (self::isAsciiUpper($ch)) {
                $allLower = false;
                if ($i > 0) {
                    $isTitle = false;
                }
            } else {
                return false;
            }
        }
        if ($allLower || $allUpper || $isTitle) {
            return isset(self::AUTH_PROSE_STOPWORDS[strtolower($token)]);
        }

        return false;
    }

    private static function looksLikeTokenCredential(string $token): bool
    {
        $len = strlen($token);
        if ($len < 4 || self::isRedactedPlaceholderToken($token) || self::isAuthProseWord($token)) {
            return false;
        }
        if ($len >= 6) {
            return true;
        }
        for ($i = 0; $i < $len; $i++) {
            if (!self::isAsciiLower($token[$i])) {
                return true;
            }
        }

        return false;
    }

    private static function looksLikeBasicToken(string $token): bool
    {
        $len = strlen($token);
        if ($len < 4 || self::isRedactedPlaceholderToken($token) || self::isAuthProseWord($token)) {
            return false;
        }
        $hasUpper = false;
        $hasLower = false;
        $hasSpecial = false;
        for ($i = 0; $i < $len; $i++) {
            $ch = $token[$i];
            if (self::isAsciiUpper($ch)) {
                $hasUpper = true;
            } elseif (self::isAsciiLower($ch)) {
                $hasLower = true;
            } elseif (self::isAsciiDigit($ch) || $ch === '+' || $ch === '/' || $ch === '=' || $ch === ':' || $ch === '-' || $ch === '_') {
                $hasSpecial = true;
            } else {
                return false;
            }
        }
        if ($len >= 8) {
            return true;
        }

        return ($hasUpper && $hasLower) || $hasSpecial;
    }

    /**
     * Encode a Unicode scalar codepoint to UTF-8 (replacing invalid/surrogate codepoints with U+FFFD).
     */
    private static function encodeCodePoint(int $cp): string
    {
        if ($cp < 0 || $cp > 0x10FFFF || ($cp >= 0xD800 && $cp <= 0xDFFF)) {
            return "\xEF\xBF\xBD";
        }
        if ($cp < 0x80) {
            return chr($cp);
        }
        if ($cp < 0x800) {
            return chr(0xC0 | ($cp >> 6)) . chr(0x80 | ($cp & 0x3F));
        }
        if ($cp < 0x10000) {
            return chr(0xE0 | ($cp >> 12))
                . chr(0x80 | (($cp >> 6) & 0x3F))
                . chr(0x80 | ($cp & 0x3F));
        }

        return chr(0xF0 | ($cp >> 18))
            . chr(0x80 | (($cp >> 12) & 0x3F))
            . chr(0x80 | (($cp >> 6) & 0x3F))
            . chr(0x80 | ($cp & 0x3F));
    }

    /**
     * Decode one strict UTF-8 sequence at offset $i. Returns [-1, 1] on invalid sequence.
     *
     * @return array{0:int, 1:int} [codePointOrNeg1, byteLength]
     */
    private static function decodeUtf8At(string $text, int $i, int $length): array
    {
        $b0 = ord($text[$i]);
        if ($b0 < 0x80) {
            return [$b0, 1];
        }
        if ($b0 >= 0xC2 && $b0 <= 0xDF && $i + 1 < $length) {
            $b1 = ord($text[$i + 1]);
            if (($b1 & 0xC0) === 0x80) {
                return [(($b0 & 0x1F) << 6) | ($b1 & 0x3F), 2];
            }

            return [-1, 1];
        }
        if ($b0 >= 0xE0 && $b0 <= 0xEF && $i + 2 < $length) {
            $b1 = ord($text[$i + 1]);
            $b2 = ord($text[$i + 2]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80) {
                $cp = (($b0 & 0x0F) << 12) | (($b1 & 0x3F) << 6) | ($b2 & 0x3F);
                if ($cp >= 0x800 && ($cp < 0xD800 || $cp > 0xDFFF)) {
                    return [$cp, 3];
                }
            }

            return [-1, 1];
        }
        if ($b0 >= 0xF0 && $b0 <= 0xF4 && $i + 3 < $length) {
            $b1 = ord($text[$i + 1]);
            $b2 = ord($text[$i + 2]);
            $b3 = ord($text[$i + 3]);
            if (($b1 & 0xC0) === 0x80 && ($b2 & 0xC0) === 0x80 && ($b3 & 0xC0) === 0x80) {
                $cp = (($b0 & 0x07) << 18) | (($b1 & 0x3F) << 12) | (($b2 & 0x3F) << 6) | ($b3 & 0x3F);
                if ($cp >= 0x10000 && $cp <= 0x10FFFF) {
                    return [$cp, 4];
                }
            }

            return [-1, 1];
        }

        return [-1, 1];
    }

    /**
     * Validate raw bytes as UTF-8, replacing any invalid byte sequence with U+FFFD.
     */
    private static function sanitizeUtf8Bytes(string $rawBytes): string
    {
        if (preg_match('//u', $rawBytes) === 1) {
            return $rawBytes;
        }
        $len = strlen($rawBytes);
        $out = '';
        $i = 0;
        while ($i < $len) {
            [$cp, $seqLen] = self::decodeUtf8At($rawBytes, $i, $len);
            if ($cp < 0) {
                $out .= "\xEF\xBF\xBD";
                $i++;
            } else {
                $out .= substr($rawBytes, $i, $seqLen);
                $i += $seqLen;
            }
        }

        return $out;
    }
}
