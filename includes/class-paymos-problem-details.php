<?php

/**
 * Paymos Payments for Gravity Forms — RFC 9457 Problem Details & Sanitized API Exception.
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
 * Canonical RFC 9457 Problem Details envelope and HTTP response helper.
 *
 * Security invariants:
 * - Always emits Content-Type: application/problem+json; charset=utf-8
 * - Always emits X-Content-Type-Options: nosniff and Cache-Control: no-store
 * - Preserves top-level detail, code, and field separately from per-field errors
 * - Never surfaces raw exception messages, stack traces, or secret values
 */
final class Paymos_GF_Problem_Details
{
    public const CONTENT_TYPE = Paymos_GF_Catalog::PROBLEM_CONTENT_TYPE;
    public const MAX_FIELD_ERRORS = 50;
    public const MAX_TEXT_LENGTH = 512;
    public const MAX_UPSTREAM_BYTES = Paymos_GF_Catalog::MAX_RESPONSE_BYTES;
    public const MAX_JSON_DEPTH = 32;

    private const VALID_CODE_RE = '/\A[a-z0-9][a-z0-9_.-]{0,63}\z/';
    private const SAFE_FRAGMENT_RE = '/\A[A-Za-z0-9_.-]{1,128}\z/';
    private const RFC9110_HEADER_NAME_RE = '/\A[A-Za-z0-9!#$%&\'*+\-.^_`|~]+\z/';
    private const SENSITIVE_HEADER_RE = '/\A(?:authorization|proxy-authorization|cookie|set-cookie|x-webhook-signature|x-.*(?:secret|token|key|signature))\z/i';

    private string $type;
    private string $title;
    private int $status;
    private string $detail;
    private ?string $code;
    private ?string $field;
    private ?string $instance;
    private ?string $traceId;

    /** @var list<array{code:string, field:?string, message:string}> */
    private array $fieldErrors;

    /** @var array<string, string> */
    private array $extraHeaders;

    /**
     * @param list<array{code:string, field:?string, message:string}> $fieldErrors
     * @param array<string, string>                                   $extraHeaders
     * @param list<string>                                            $explicitSecrets
     */
    public function __construct(
        int $status,
        ?string $code,
        string $detail,
        ?string $title = null,
        ?string $type = null,
        ?string $field = null,
        array $fieldErrors = [],
        array $extraHeaders = [],
        ?string $instance = null,
        ?string $traceId = null,
        array $explicitSecrets = []
    ) {
        $this->status = ($status >= 400 && $status <= 599) ? $status : 500;
        $this->code = ($code !== null && self::isSafeCode($code, $explicitSecrets))
            ? $code
            : self::defaultCodeForStatus($this->status);
        $this->type = ($type !== null && self::isValidTypeUri($type, $explicitSecrets))
            ? $type
            : self::problemTypeUri($this->code);

        $safeTitle = ($title !== null && trim($title) !== '')
            ? Paymos_GF_Redactor::redactAndTruncate($title, 160, $explicitSecrets)
            : '';
        $this->title = $safeTitle !== '' ? $safeTitle : Paymos_GF_Catalog::defaultStatusTitle($this->status);

        $safeDetail = Paymos_GF_Redactor::redactAndTruncate($detail, self::MAX_TEXT_LENGTH, $explicitSecrets);
        $this->detail = $safeDetail !== '' ? $safeDetail : $this->title;

        $safeField = ($field !== null && trim($field) !== '')
            ? Paymos_GF_Redactor::redactAndTruncate($field, 128, $explicitSecrets)
            : '';
        $this->field = $safeField !== '' ? $safeField : null;

        $safeInstance = ($instance !== null && trim($instance) !== '')
            ? Paymos_GF_Redactor::redactAndTruncate($instance, 256, $explicitSecrets)
            : '';
        $this->instance = $safeInstance !== '' ? $safeInstance : null;

        $safeTraceId = ($traceId !== null && trim($traceId) !== '')
            ? Paymos_GF_Redactor::redactAndTruncate($traceId, 128, $explicitSecrets)
            : '';
        $this->traceId = $safeTraceId !== '' ? $safeTraceId : null;

        $this->fieldErrors = array_slice($fieldErrors, 0, self::MAX_FIELD_ERRORS);
        $this->extraHeaders = $extraHeaders;
    }

    /**
     * Build a caller-safe local RFC 9457 Problem Details envelope with fixed detail string.
     *
     * @param array<string, string> $extraHeaders
     */
    public static function create(
        int $status,
        string $code,
        string $detail,
        ?string $title = null,
        array $extraHeaders = []
    ): self {
        return new self(
            $status,
            $code,
            $detail,
            $title,
            self::problemTypeUri($code),
            null,
            [],
            $extraHeaders
        );
    }

    /**
     * Parse and sanitize an upstream Paymos API RFC 9457 Problem Details body (flat or multi-error),
     * falling back to a fixed safe summary without ever leaking raw upstream text or secrets.
     *
     * @param list<string> $explicitSecrets
     */
    public static function fromUpstream(int $httpStatus, string $rawBody, array $explicitSecrets = []): self
    {
        $resolvedStatus = ($httpStatus >= 400 && $httpStatus <= 599) ? $httpStatus : 502;
        $fallbackCode = self::defaultCodeForStatus($resolvedStatus);
        $fallbackTitle = Paymos_GF_Catalog::defaultStatusTitle($resolvedStatus);

        if ($rawBody !== '' && strlen($rawBody) <= self::MAX_UPSTREAM_BYTES && preg_match('//u', $rawBody) === 1) {
            try {
                $rawObj = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $rawObj = null;
                $decoded = null;
            }

            if ($rawObj instanceof \stdClass && is_array($decoded)) {
                $bodyStatusValid = true;
                if (array_key_exists('status', $decoded) && $decoded['status'] !== null) {
                    if (!is_int($decoded['status']) || $decoded['status'] < 400 || $decoded['status'] > 599) {
                        $bodyStatusValid = false;
                    }
                }

                if ($bodyStatusValid) {
                    $rawCode = isset($decoded['code']) && is_string($decoded['code']) ? $decoded['code'] : null;
                    $rawType = isset($decoded['type']) && is_string($decoded['type']) ? $decoded['type'] : null;
                    $rawTitle = isset($decoded['title']) && is_string($decoded['title']) ? $decoded['title'] : null;
                    $rawDetail = isset($decoded['detail']) && is_string($decoded['detail']) ? $decoded['detail'] : null;
                    $rawField = isset($decoded['field']) && is_string($decoded['field']) ? $decoded['field'] : null;
                    $rawInstance = isset($decoded['instance']) && is_string($decoded['instance']) ? $decoded['instance'] : null;
                    $rawTraceId = isset($decoded['trace_id']) && is_string($decoded['trace_id']) ? $decoded['trace_id'] : null;

                    $cleanedTitle = $rawTitle !== null
                        ? Paymos_GF_Redactor::redactAndTruncate($rawTitle, 160, $explicitSecrets)
                        : '';
                    $cleanedDetail = $rawDetail !== null
                        ? Paymos_GF_Redactor::redactAndTruncate($rawDetail, self::MAX_TEXT_LENGTH, $explicitSecrets)
                        : '';

                    $parsedFieldErrors = [];
                    if (isset($decoded['errors']) && is_array($decoded['errors']) && array_is_list($decoded['errors'])) {
                        foreach (array_slice($decoded['errors'], 0, self::MAX_FIELD_ERRORS) as $item) {
                            if (!is_array($item)) {
                                continue;
                            }
                            $eCode = isset($item['code']) && is_string($item['code']) ? $item['code'] : null;
                            $eMsg = isset($item['message']) && is_string($item['message']) ? $item['message'] : null;
                            $eField = isset($item['field']) && is_string($item['field']) ? $item['field'] : null;
                            if ($eCode === null || $eMsg === null) {
                                continue;
                            }
                            $safeMsg = Paymos_GF_Redactor::redactAndTruncate($eMsg, 240, $explicitSecrets);
                            if ($safeMsg === '') {
                                continue;
                            }
                            $safeItemCode = self::isSafeCode($eCode, $explicitSecrets) ? $eCode : $fallbackCode;
                            $safeItemField = $eField !== null
                                ? Paymos_GF_Redactor::redactAndTruncate($eField, 128, $explicitSecrets)
                                : '';
                            $parsedFieldErrors[] = [
                                'code'    => $safeItemCode,
                                'field'   => $safeItemField !== '' ? $safeItemField : null,
                                'message' => $safeMsg,
                            ];
                        }
                    }

                    $hasValidCode = ($rawCode !== null && self::isSafeCode($rawCode, $explicitSecrets));
                    if ($cleanedTitle !== '' || $cleanedDetail !== '' || $hasValidCode || $parsedFieldErrors !== []) {
                        $safeCode = $hasValidCode ? $rawCode : $fallbackCode;
                        $safeType = ($rawType !== null && self::isValidTypeUri($rawType, $explicitSecrets))
                            ? $rawType
                            : self::problemTypeUri($safeCode);

                        return new self(
                            $resolvedStatus,
                            $safeCode,
                            $cleanedDetail !== '' ? $cleanedDetail : ($cleanedTitle !== '' ? $cleanedTitle : $fallbackTitle),
                            $cleanedTitle !== '' ? $cleanedTitle : $fallbackTitle,
                            $safeType,
                            $rawField,
                            $parsedFieldErrors,
                            [],
                            $rawInstance,
                            $rawTraceId,
                            $explicitSecrets
                        );
                    }
                }
            }
        }

        return new self(
            $resolvedStatus,
            $fallbackCode,
            "Paymos API returned HTTP {$resolvedStatus} ({$fallbackTitle}).",
            $fallbackTitle,
            self::problemTypeUri($fallbackCode)
        );
    }

    /**
     * @param list<string> $explicitSecrets
     */
    public static function isSafeCode(mixed $code, array $explicitSecrets = []): bool
    {
        if (!is_string($code) || preg_match(self::VALID_CODE_RE, $code) !== 1) {
            return false;
        }
        if (Paymos_GF_Redactor::containsAnchoredSecretPrefix($code)) {
            return false;
        }

        return Paymos_GF_Redactor::redactSecrets($code, $explicitSecrets) === $code;
    }

    /**
     * Validate that a Problem Details type URI is either "about:blank" or a safe https://paymos.io/... URI.
     *
     * @param list<string> $explicitSecrets
     */
    public static function isValidTypeUri(mixed $uri, array $explicitSecrets = []): bool
    {
        if (!is_string($uri) || $uri === '' || strlen($uri) > self::MAX_TEXT_LENGTH) {
            return false;
        }
        if ($uri === 'about:blank') {
            return true;
        }
        if (!Paymos_GF_Validation::isAsciiOnly($uri) || Paymos_GF_Redactor::containsControlChar($uri)) {
            return false;
        }
        if (strpbrk($uri, "\\@? \t;") !== false) {
            return false;
        }
        if (!str_starts_with($uri, 'https://paymos.io')) {
            return false;
        }

        $rest = substr($uri, strlen('https://paymos.io'));
        $fragmentPart = null;
        if ($rest === '') {
            $pathPart = '/';
        } elseif (str_starts_with($rest, '/')) {
            if (str_contains($rest, '#')) {
                [$pathPart, $fragmentPart] = explode('#', $rest, 2);
            } else {
                $pathPart = $rest;
            }
        } elseif (str_starts_with($rest, '#')) {
            $pathPart = '/';
            $fragmentPart = substr($rest, 1);
        } else {
            return false;
        }

        $parsed = parse_url($uri);
        if (
            !is_array($parsed)
            || ($parsed['scheme'] ?? '') !== 'https'
            || ($parsed['host'] ?? '') !== 'paymos.io'
            || isset($parsed['port'])
            || isset($parsed['user'])
            || isset($parsed['pass'])
            || isset($parsed['query'])
        ) {
            return false;
        }

        try {
            Paymos_GF_Validation::validateApiPath($pathPart);
        } catch (InvalidArgumentException) {
            return false;
        }

        if ($fragmentPart !== null && preg_match(self::SAFE_FRAGMENT_RE, $fragmentPart) !== 1) {
            return false;
        }

        try {
            $inspection = Paymos_GF_Validation::inspectMultiPassPercent($uri);
        } catch (InvalidArgumentException) {
            return false;
        }
        if ($inspection['exceeded']) {
            return false;
        }
        foreach ($inspection['passes'] as $candidate) {
            if (
                Paymos_GF_Redactor::containsControlChar($candidate)
                || Paymos_GF_Redactor::containsAnchoredSecretPrefix($candidate)
                || Paymos_GF_Redactor::redactSecrets($candidate, $explicitSecrets) !== $candidate
            ) {
                return false;
            }
        }

        return true;
    }

    public static function problemTypeUri(?string $code): string
    {
        if ($code !== null && self::isSafeCode($code)) {
            return Paymos_GF_Catalog::PROBLEM_TYPE_PREFIX . $code;
        }

        return Paymos_GF_Catalog::ERROR_CODES_DOCS_URL;
    }

    public static function defaultCodeForStatus(int $status): string
    {
        $mapped = Paymos_GF_Catalog::httpErrorCategory($status);
        if ($mapped !== null) {
            return $mapped;
        }

        return match ($status) {
            405     => 'method_not_allowed',
            413     => 'payload_too_large',
            415     => 'unsupported_media_type',
            422     => 'validation',
            502     => 'bad_gateway',
            504     => 'request_timeout',
            default => $status >= 500 ? 'upstream_error' : 'api_error',
        };
    }

    public function getType(): string
    {
        return $this->type;
    }

    public function getTitle(): string
    {
        return $this->title;
    }

    public function getStatus(): int
    {
        return $this->status;
    }

    public function getDetail(): string
    {
        return $this->detail;
    }

    public function getCode(): ?string
    {
        return $this->code;
    }

    public function getField(): ?string
    {
        return $this->field;
    }

    public function getInstance(): ?string
    {
        return $this->instance;
    }

    public function getTraceId(): ?string
    {
        return $this->traceId;
    }

    /**
     * @return list<array{code:string, field:?string, message:string}>
     */
    public function getFieldErrors(): array
    {
        return $this->fieldErrors;
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        $payload = [
            'type'   => $this->type,
            'title'  => $this->title,
            'status' => $this->status,
            'detail' => $this->detail,
        ];

        if ($this->code !== null) {
            $payload['code'] = $this->code;
        }
        if ($this->field !== null) {
            $payload['field'] = $this->field;
        }
        if ($this->instance !== null) {
            $payload['instance'] = $this->instance;
        }
        if ($this->traceId !== null) {
            $payload['trace_id'] = $this->traceId;
        }
        if ($this->fieldErrors !== []) {
            $serialized = [];
            foreach ($this->fieldErrors as $item) {
                $entry = ['code' => $item['code']];
                if ($item['field'] !== null) {
                    $entry['field'] = $item['field'];
                }
                $entry['message'] = $item['message'];
                $serialized[] = $entry;
            }
            $payload['errors'] = $serialized;
        }

        return $payload;
    }

    /**
     * Mandatory RFC 9457 security response headers plus validated safe extra headers.
     *
     * @return array<string, string>
     */
    public function getHeaders(): array
    {
        $headers = [
            'Content-Type'           => self::CONTENT_TYPE,
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control'          => 'no-store',
        ];

        $protected = ['content-type', 'x-content-type-options', 'cache-control'];
        foreach ($this->extraHeaders as $name => $value) {
            if (!is_string($name) || !is_string($value)) {
                continue;
            }
            if (preg_match(self::RFC9110_HEADER_NAME_RE, $name) !== 1) {
                continue;
            }
            if (Paymos_GF_Redactor::containsControlChar($value)) {
                continue;
            }
            $lower = strtolower($name);
            if (in_array($lower, $protected, true) || preg_match(self::SENSITIVE_HEADER_RE, $lower) === 1) {
                continue;
            }
            $headers[$name] = Paymos_GF_Redactor::redactSecrets($value);
        }

        return $headers;
    }

    public function toJson(): string
    {
        return json_encode(
            $this->toArray(),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
    }

    public function toSafeSummary(): string
    {
        $parts = ['HTTP ' . $this->status];
        if ($this->code !== null) {
            $parts[] = '[' . $this->code . ']';
        }
        $parts[] = $this->detail !== '' ? $this->detail : $this->title;
        $summary = implode(' ', $parts);

        if ($this->field !== null) {
            $summary .= ' (field: ' . $this->field . ')';
        } elseif ($this->fieldErrors !== []) {
            $count = count($this->fieldErrors);
            $noun = $count === 1 ? 'field error' : 'field errors';
            $summary .= " ({$count} {$noun})";
        }

        return $summary;
    }

    /**
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function toHttpResponse(): array
    {
        return [
            'status'  => $this->status,
            'headers' => $this->getHeaders(),
            'body'    => $this->toJson(),
        ];
    }
}

/**
 * Exception carrying a sanitized RFC 9457 Problem Details envelope (never leaks secrets).
 */
final class Paymos_GF_Api_Exception extends RuntimeException
{
    private Paymos_GF_Problem_Details $problem;

    public function __construct(Paymos_GF_Problem_Details $problem, ?Throwable $previous = null)
    {
        $this->problem = $problem;
        parent::__construct($problem->toSafeSummary(), $problem->getStatus(), $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->problem->getStatus();
    }

    public function getErrorCode(): string
    {
        return $this->problem->getCode() ?? Paymos_GF_Problem_Details::defaultCodeForStatus($this->problem->getStatus());
    }

    public function getProblemDetails(): Paymos_GF_Problem_Details
    {
        return $this->problem;
    }
}
