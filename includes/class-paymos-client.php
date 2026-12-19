<?php

/**
 * Paymos Payments for Gravity Forms — Zero-Dependency Merchant API v1 Client.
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
 * Zero-dependency PHP 8.1-8.4 Paymos Merchant API v1 client for WordPress & standalone tests.
 *
 * Security & wire-contract invariants:
 * - Single shared API origin https://api.paymos.io (Production vs Sandbox selected by key prefix).
 * - Loopback HTTP (127.0.0.1, localhost, [::1]) requires explicit $allowInsecureLoopback = true.
 * - Uses wp_remote_request() inside WordPress (sslverify=true, redirection=0, 1 MiB cap) or
 *   hardened cURL / native PHP streams (TLS 1.2+, max_redirects=0, 1 MiB cap) outside WordPress.
 * - Enforces strict 6-pass route-vs-role/environment policy and never signs /v1/time*.
 * - Enforces strict 8-field allowlist on POST /v1/invoices and strict 2-field allowlist on
 *   POST /v1/payment-channels.
 * - Validates returned Hosted Checkout payment_url strictly against checkout.paymos.io / pay.paymos.io.
 * - Enforces strict top-level JSON array response on GET /v1/balances (rk_* payout key).
 * - Never follows 3xx redirects; redacts secrets from all upstream RFC 9457 ProblemDetails errors.
 */
final class Paymos_GF_Client
{
    public const DEFAULT_TIMEOUT_SECONDS = Paymos_GF_Catalog::DEFAULT_TIMEOUT_SECONDS;
    public const MIN_TIMEOUT_SECONDS = Paymos_GF_Catalog::MIN_TIMEOUT_SECONDS;
    public const MAX_TIMEOUT_SECONDS = Paymos_GF_Catalog::MAX_TIMEOUT_SECONDS;
    public const DEFAULT_MAX_RETRIES = Paymos_GF_Catalog::DEFAULT_MAX_RETRIES;
    public const DEFAULT_BASE_DELAY_MS = Paymos_GF_Catalog::DEFAULT_BASE_DELAY_MS;
    public const DEFAULT_MAX_PAGES = Paymos_GF_Catalog::DEFAULT_MAX_PAGES;
    public const MAX_RESPONSE_BYTES = Paymos_GF_Catalog::MAX_RESPONSE_BYTES; // 1 MiB
    public const MAX_JSON_DEPTH = 32;

    /** @var list<string> */
    private const IDEMPOTENT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS'];

    /** @var list<string> */
    private const RATE_LIMIT_RETRY_METHODS = ['GET', 'HEAD', 'OPTIONS', 'POST'];

    private string $apiKey;
    private string $apiSecret;
    private string $projectId;
    private string $baseUrl;
    private int $timeoutSeconds;
    private int $maxRetries;
    private int $baseDelayMs;
    private bool $allowLoopback;
    private bool $useWpHttp;

    /** @var array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null */
    private ?array $keyMeta;

    /** @var callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /** @var callable(int): void */
    private $sleeper;

    /**
     * @param callable(string, string, array<string, string>, string): array{status:int, body:string, headers?:array<string, string>}|null $transport
     * @param callable(): int|null                                                                                                             $clock
     * @param callable(int): void|null                                                                                                         $sleeper
     * @throws InvalidArgumentException
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $projectId = '',
        string $baseUrl = Paymos_GF_Catalog::API_BASE_URL,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null,
        bool $allowInsecureLoopback = false,
        int $maxRetries = self::DEFAULT_MAX_RETRIES,
        int $baseDelayMs = self::DEFAULT_BASE_DELAY_MS,
        ?callable $sleeper = null,
        ?bool $useWpHttp = null
    ) {
        if ($apiKey !== '' || $apiSecret !== '') {
            $this->keyMeta = Paymos_GF_Redactor::validateCredentialPair($apiKey, $apiSecret);
        } else {
            $this->keyMeta = null;
        }

        if ($projectId !== '') {
            Paymos_GF_Validation::validateProjectId($projectId);
        }

        $this->apiKey = $apiKey;
        $this->apiSecret = $apiSecret;
        $this->projectId = $projectId;
        $this->allowLoopback = $allowInsecureLoopback;
        $this->baseUrl = Paymos_GF_Validation::validateApiBaseUrl($baseUrl, $allowInsecureLoopback);
        $this->timeoutSeconds = max(self::MIN_TIMEOUT_SECONDS, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
        $this->maxRetries = max(0, min(5, $maxRetries));
        $this->baseDelayMs = max(0, min(10000, $baseDelayMs));
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
        $this->sleeper = $sleeper ?? static function (int $delayMs): void {
            if ($delayMs > 0) {
                usleep($delayMs * 1000);
            }
        };
        $this->useWpHttp = $useWpHttp ?? function_exists('wp_remote_request');
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function hasCredentials(): bool
    {
        return $this->keyMeta !== null && $this->apiKey !== '' && $this->apiSecret !== '';
    }

    public function isSandbox(): bool
    {
        return $this->keyMeta !== null && $this->keyMeta['environment'] === 'sandbox';
    }

    /**
     * @return array{role:'payment'|'payout', environment:'live'|'sandbox', masked_key:string}|null
     */
    public function getKeyMetadata(): ?array
    {
        return $this->keyMeta;
    }

    // -------------------------------------------------------------------------
    // System (unsigned GET /v1/time)
    // -------------------------------------------------------------------------

    /**
     * Query canonical Paymos server time via unsigned GET /v1/time -> {"server_time": <int64>}.
     *
     * @return array{server_time:int}
     * @throws Paymos_GF_Api_Exception
     */
    public function getTime(): array
    {
        $response = $this->request('GET', '/v1/time', null, [], false);
        if (
            !isset($response['server_time'])
            || !is_int($response['server_time'])
            || $response['server_time'] <= 0
            || $response['server_time'] > Paymos_GF_Catalog::MAX_UNIX_TIMESTAMP
        ) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'invalid_upstream_payload',
                    'Paymos API time response is missing a valid integer server_time.'
                )
            );
        }

        return ['server_time' => $response['server_time']];
    }

    // -------------------------------------------------------------------------
    // Invoices (requires Payment key pk_live_* / pk_test_*)
    // -------------------------------------------------------------------------

    /**
     * Build and validate the strict 8-field payload for POST /v1/invoices.
     *
     * Allowed fields ONLY:
     *   project_id, amount, currency, external_order_id, network,
     *   customer_fee_percent, client_id, products
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException
     */
    public function buildInvoicePayload(array $params): array
    {
        foreach (array_keys($params) as $field) {
            if (!is_string($field) || !in_array($field, Paymos_GF_Catalog::INVOICE_CREATE_ALLOWED_FIELDS, true)) {
                throw new InvalidArgumentException(
                    'POST /v1/invoices rejects unknown field "' . Paymos_GF_Redactor::sanitizeForDisplay((string) $field) . '".'
                );
            }
        }

        if (array_key_exists('project_id', $params) && $params['project_id'] !== null) {
            if (!is_string($params['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $rawProjectId = trim($params['project_id']);
        } else {
            $rawProjectId = $this->projectId;
        }
        $projectId = Paymos_GF_Validation::validateProjectId($rawProjectId);

        if (!isset($params['currency']) || !is_string($params['currency'])) {
            throw new InvalidArgumentException('Invoice currency is required.');
        }
        $currency = strtoupper(trim($params['currency']));
        if (!Paymos_GF_Catalog::isSupportedCurrency($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        if (!array_key_exists('amount', $params)) {
            throw new InvalidArgumentException('Invoice amount is required.');
        }
        $amount = Paymos_GF_Validation::formatAmountForCurrency($params['amount'], $currency);

        if (!isset($params['external_order_id']) || !is_string($params['external_order_id'])) {
            throw new InvalidArgumentException('Invoice external_order_id is required.');
        }
        $externalOrderId = trim($params['external_order_id']);
        if (
            $externalOrderId === ''
            || strlen($externalOrderId) > 128
            || Paymos_GF_Redactor::containsControlChar($externalOrderId)
            || str_starts_with(strtolower($externalOrderId), 'wgt_')
            || Paymos_GF_Redactor::containsAnchoredSecretPrefix($externalOrderId)
        ) {
            throw new InvalidArgumentException(
                'external_order_id must be 1..128 characters without controls, "wgt_" prefix, or secret prefixes.'
            );
        }

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (array_key_exists('network', $params) && $params['network'] !== null && $params['network'] !== '') {
            if (!is_string($params['network'])) {
                throw new InvalidArgumentException('Invoice network must be a string.');
            }
            if (!Paymos_GF_Catalog::isCryptoCurrency($currency)) {
                throw new InvalidArgumentException('network may only be set on crypto-priced invoices.');
            }
            $network = strtoupper(trim($params['network']));
            if (!Paymos_GF_Catalog::isDepositNetwork($network)) {
                throw new InvalidArgumentException('Unsupported Paymos deposit network.');
            }
            $payload['network'] = $network;
        }

        if (array_key_exists('customer_fee_percent', $params) && $params['customer_fee_percent'] !== null && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('client_id', $params) && $params['client_id'] !== null && $params['client_id'] !== '') {
            if (!is_string($params['client_id'])) {
                throw new InvalidArgumentException('client_id must be a string.');
            }
            $clientId = trim($params['client_id']);
            if (
                $clientId === ''
                || Paymos_GF_Redactor::containsControlChar($clientId)
                || Paymos_GF_Redactor::utf16Length($clientId) > 200
                || Paymos_GF_Redactor::containsAnchoredSecretPrefix($clientId)
            ) {
                throw new InvalidArgumentException('client_id must be 1..200 UTF-16 code units without controls or secrets.');
            }
            $payload['client_id'] = $clientId;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            if (!is_array($params['products']) || !array_is_list($params['products']) || $params['products'] === [] || count($params['products']) > 50) {
                throw new InvalidArgumentException('Invoice products must contain 1 to 50 items when provided.');
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Each product item must be an object.');
                }
                foreach (array_keys($item) as $pField) {
                    if (!is_string($pField) || !in_array($pField, Paymos_GF_Catalog::INVOICE_PRODUCT_ALLOWED_FIELDS, true)) {
                        throw new InvalidArgumentException('Product item contains an unsupported field.');
                    }
                }
                $title = isset($item['title']) && is_string($item['title']) ? trim($item['title']) : '';
                if (
                    $title === ''
                    || Paymos_GF_Redactor::containsControlChar($title)
                    || Paymos_GF_Redactor::utf8Length($title) > 200
                ) {
                    throw new InvalidArgumentException('Each product item requires a valid title (1..200 chars).');
                }
                if (is_bool($item['quantity'] ?? null) || !is_int($item['quantity'] ?? null) || $item['quantity'] < 1 || $item['quantity'] > 2147483647) {
                    throw new InvalidArgumentException('Each product item requires an integer quantity >= 1.');
                }
                $rawUnit = $item['unit_amount'] ?? null;
                if (!is_string($rawUnit) || $rawUnit !== trim($rawUnit) || !Paymos_GF_Validation::isValidNonNegativeDecimal($rawUnit)) {
                    throw new InvalidArgumentException('Each product item requires a canonical decimal unit_amount string.');
                }

                $cleanItem = [
                    'title'       => $title,
                    'quantity'    => $item['quantity'],
                    'unit_amount' => $rawUnit,
                ];
                if (array_key_exists('description', $item) && $item['description'] !== null) {
                    if (!is_string($item['description'])) {
                        throw new InvalidArgumentException('Product description must be a string.');
                    }
                    $desc = trim($item['description']);
                    if ($desc !== '') {
                        if (
                            Paymos_GF_Redactor::containsControlChar($desc)
                            || Paymos_GF_Redactor::utf8Length($desc) > 2000
                        ) {
                            throw new InvalidArgumentException('Product description must be <= 2000 chars without controls.');
                        }
                        $cleanItem['description'] = $desc;
                    }
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        return $payload;
    }

    /**
     * Create a Hosted Checkout invoice via POST /v1/invoices (strict 8-field allowlist + payment_url verification).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function createInvoice(array $params): array
    {
        $payload = $this->buildInvoicePayload($params);
        $response = $this->request('POST', '/v1/invoices', $payload, [], true);
        self::assertSafeResponseCheckoutUrl($response, true);

        return $response;
    }

    /**
     * Fetch an invoice via GET /v1/invoices/{id} (enforces inv_* prefix + validates payment_url).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function getInvoice(string $invoiceId): array
    {
        $cleanId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);
        $response = $this->request('GET', '/v1/invoices/' . Paymos_GF_Validation::encodePathSegment($cleanId), null, [], true);
        self::assertSafeResponseCheckoutUrl($response, false);

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices.
     *
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function listInvoices(array $filters = []): array
    {
        return $this->request('GET', '/v1/invoices', null, $filters, true);
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel (requires inv_* + reason 1..500 codepoints).
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function cancelInvoice(string $invoiceId, string $reason): array
    {
        $cleanId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);
        $cleanReason = self::validateCancellationReason($reason);

        $response = $this->request(
            'POST',
            '/v1/invoices/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
        self::assertSafeResponseCheckoutUrl($response, false);

        return $response;
    }

    /**
     * Confirm payment asset and deposit network via POST /v1/invoices/{id}/confirm-payment.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function confirmInvoicePayment(string $invoiceId, string $currency, string $network): array
    {
        $cleanId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);
        $cleanCurrency = strtoupper(trim($currency));
        if (!Paymos_GF_Catalog::isCryptoCurrency($cleanCurrency)) {
            throw new InvalidArgumentException('Unsupported Paymos settlement asset for confirm-payment.');
        }
        $cleanNetwork = strtoupper(trim($network));
        if (!Paymos_GF_Catalog::isDepositNetwork($cleanNetwork)) {
            throw new InvalidArgumentException('Unsupported Paymos deposit network for confirm-payment.');
        }

        $response = $this->request(
            'POST',
            '/v1/invoices/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/confirm-payment',
            [
                'currency' => $cleanCurrency,
                'network'  => $cleanNetwork,
            ],
            [],
            true
        );
        self::assertSafeResponseCheckoutUrl($response, false);

        return $response;
    }

    /**
     * Simulate an invoice payment in Sandbox via POST /v1/sandbox/invoices/{id}/simulate-payment.
     *
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function simulateInvoicePayment(string $invoiceId, string $stage = 'paid'): array
    {
        $cleanId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);
        $cleanStage = strtolower(trim($stage));
        if (!in_array($cleanStage, Paymos_GF_Catalog::SANDBOX_INVOICE_STAGES, true)) {
            throw new InvalidArgumentException('Sandbox invoice stage must be "paid", "overpaid", "underpay", or "cancel".');
        }

        return $this->request(
            'POST',
            '/v1/sandbox/invoices/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/simulate-payment',
            ['stage' => $cleanStage],
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Payment Channels & Deposits (requires Payment key pk_*)
    // -------------------------------------------------------------------------

    /**
     * Create a reusable payment channel via POST /v1/payment-channels.
     *
     * Strictly accepts ONLY project_id and external_id (NEVER accepts network or extra fields).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    public function createPaymentChannel(array $params): array
    {
        foreach (array_keys($params) as $field) {
            if (!is_string($field) || !in_array($field, Paymos_GF_Catalog::PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS, true)) {
                throw new InvalidArgumentException(
                    'POST /v1/payment-channels accepts ONLY project_id and external_id.'
                );
            }
        }

        if (array_key_exists('project_id', $params) && $params['project_id'] !== null) {
            if (!is_string($params['project_id'])) {
                throw new InvalidArgumentException('project_id must be a string.');
            }
            $rawProjectId = trim($params['project_id']);
        } else {
            $rawProjectId = $this->projectId;
        }
        $projectId = Paymos_GF_Validation::validateProjectId($rawProjectId);

        if (!isset($params['external_id']) || !is_string($params['external_id'])) {
            throw new InvalidArgumentException('Payment channel external_id is required.');
        }
        $externalId = trim($params['external_id']);
        if (
            $externalId === ''
            || strlen($externalId) > 128
            || Paymos_GF_Redactor::containsControlChar($externalId)
            || Paymos_GF_Redactor::containsAnchoredSecretPrefix($externalId)
        ) {
            throw new InvalidArgumentException(
                'Payment channel external_id must be 1..128 characters without controls or secret prefixes.'
            );
        }

        return $this->request(
            'POST',
            '/v1/payment-channels',
            [
                'project_id'  => $projectId,
                'external_id' => $externalId,
            ],
            [],
            true
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function getPaymentChannel(string $channelId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('GET', '/v1/payment-channels/' . Paymos_GF_Validation::encodePathSegment($cleanId), null, [], true);
    }

    /**
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     */
    public function listPaymentChannels(array $filters = []): array
    {
        return $this->request('GET', '/v1/payment-channels', null, $filters, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function blockPaymentChannel(string $channelId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('POST', '/v1/payment-channels/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/block', null, [], true);
    }

    /**
     * @return array<string, mixed>
     */
    public function unblockPaymentChannel(string $channelId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($channelId, 'payment_channel_id');

        return $this->request('POST', '/v1/payment-channels/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/unblock', null, [], true);
    }

    /**
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     */
    public function listPaymentChannelDeposits(array $filters = []): array
    {
        return $this->request('GET', '/v1/payment-channel-deposits', null, $filters, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function getPaymentChannelDeposit(string $depositId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($depositId, 'deposit_id');

        return $this->request('GET', '/v1/payment-channel-deposits/' . Paymos_GF_Validation::encodePathSegment($cleanId), null, [], true);
    }

    // -------------------------------------------------------------------------
    // Refunds (requires Payment key pk_*)
    // -------------------------------------------------------------------------

    /**
     * Create a server-calculated full or overpayment refund via POST /v1/refunds.
     *
     * @param array<string, mixed> $extraParams Checked to reject forbidden finance fields.
     * @return array<string, mixed>
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId, array $extraParams = []): array
    {
        foreach (Paymos_GF_Catalog::REFUND_FORBIDDEN_FIELDS as $forbidden) {
            if (array_key_exists($forbidden, $extraParams)) {
                throw new InvalidArgumentException("Refund requests must not specify server-calculated field \"{$forbidden}\".");
            }
        }
        if ($extraParams !== []) {
            throw new InvalidArgumentException('Refund requests accept only invoice_id, mode, and external_order_id.');
        }

        $cleanInvoiceId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);
        $cleanMode = strtolower(trim($mode));
        if (!in_array($cleanMode, Paymos_GF_Catalog::REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }
        $cleanOrderId = trim($externalOrderId);
        if (
            $cleanOrderId === ''
            || Paymos_GF_Redactor::utf16Length($cleanOrderId) > 200
            || Paymos_GF_Redactor::containsControlChar($cleanOrderId)
            || Paymos_GF_Redactor::containsAnchoredSecretPrefix($cleanOrderId)
        ) {
            throw new InvalidArgumentException('Refund external_order_id is required (1..200 UTF-16 code units).');
        }

        return $this->request(
            'POST',
            '/v1/refunds',
            [
                'invoice_id'        => $cleanInvoiceId,
                'mode'              => $cleanMode,
                'external_order_id' => $cleanOrderId,
            ],
            [],
            true
        );
    }

    /**
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     */
    public function listRefunds(array $filters = []): array
    {
        return $this->request('GET', '/v1/refunds', null, $filters, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function getRefund(string $refundId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($refundId, 'refund_id');

        return $this->request('GET', '/v1/refunds/' . Paymos_GF_Validation::encodePathSegment($cleanId), null, [], true);
    }

    /**
     * @return array<string, mixed>
     */
    public function simulateRefund(string $refundId, string $status = 'completed'): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($refundId, 'refund_id');
        $cleanStatus = strtolower(trim($status));
        if (!in_array($cleanStatus, Paymos_GF_Catalog::SANDBOX_REFUND_STATUSES, true)) {
            throw new InvalidArgumentException('Sandbox refund status must be "completed", "failed", or "cancelled".');
        }

        return $this->request(
            'POST',
            '/v1/sandbox/refunds/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/simulate',
            ['status' => $cleanStatus],
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Balances & Withdrawals (requires Payout key rk_*)
    // -------------------------------------------------------------------------

    /**
     * Fetch merchant balances via GET /v1/balances (strict top-level JSON array, requires rk_*).
     *
     * @return list<array{currency:string, available:string}>
     * @throws Paymos_GF_Api_Exception
     */
    public function getBalances(): array
    {
        $response = $this->request('GET', '/v1/balances', null, [], true, true);
        $validated = [];

        foreach ($response as $row) {
            if (
                !is_array($row)
                || !isset($row['currency'], $row['available'])
                || !is_string($row['currency'])
                || trim($row['currency']) === ''
                || !Paymos_GF_Validation::isValidNonNegativeDecimal($row['available'])
            ) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'invalid_upstream_payload',
                        'Paymos API balances payload contains an invalid balance entry.'
                    )
                );
            }
            $validated[] = [
                'currency'  => $row['currency'],
                'available' => $row['available'],
            ];
        }

        return $validated;
    }

    /**
     * Create a withdrawal via POST /v1/withdrawals (requires rk_* and withdrawal network; rejects NEAR/SUI).
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createWithdrawal(array $params): array
    {
        foreach (array_keys($params) as $field) {
            if (!is_string($field) || !in_array($field, Paymos_GF_Catalog::WITHDRAWAL_CREATE_ALLOWED_FIELDS, true)) {
                throw new InvalidArgumentException(
                    'POST /v1/withdrawals rejects unknown field "' . Paymos_GF_Redactor::sanitizeForDisplay((string) $field) . '".'
                );
            }
        }

        $currency = isset($params['currency']) && is_string($params['currency']) ? strtoupper(trim($params['currency'])) : '';
        if (!Paymos_GF_Catalog::isCryptoCurrency($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos withdrawal asset.');
        }
        $network = isset($params['network']) && is_string($params['network']) ? strtoupper(trim($params['network'])) : '';
        if (!Paymos_GF_Catalog::isWithdrawalNetwork($network)) {
            throw new InvalidArgumentException('Unsupported Paymos withdrawal network (NEAR and SUI are deposit-only).');
        }
        $rawAmount = $params['amount'] ?? null;
        if (!is_string($rawAmount) || $rawAmount !== trim($rawAmount) || !Paymos_GF_Validation::isValidPositiveDecimal($rawAmount)) {
            throw new InvalidArgumentException('Withdrawal amount must be a strictly positive canonical decimal string.');
        }
        $address = isset($params['destination_address']) && is_string($params['destination_address'])
            ? trim($params['destination_address'])
            : '';
        if (
            $address === ''
            || strlen($address) > 256
            || Paymos_GF_Redactor::containsControlChar($address)
            || Paymos_GF_Redactor::containsAnchoredSecretPrefix($address)
        ) {
            throw new InvalidArgumentException('Withdrawal destination_address is required (1..256 chars, no controls or secret prefixes).');
        }
        $externalOrderId = isset($params['external_order_id']) && is_string($params['external_order_id'])
            ? trim($params['external_order_id'])
            : '';
        if (
            $externalOrderId === ''
            || Paymos_GF_Redactor::utf16Length($externalOrderId) > 200
            || Paymos_GF_Redactor::containsControlChar($externalOrderId)
            || Paymos_GF_Redactor::containsAnchoredSecretPrefix($externalOrderId)
        ) {
            throw new InvalidArgumentException('Withdrawal external_order_id is required (1..200 UTF-16 code units).');
        }

        return $this->request(
            'POST',
            '/v1/withdrawals',
            [
                'destination_address' => $address,
                'network'             => $network,
                'currency'            => $currency,
                'amount'              => $rawAmount,
                'external_order_id'   => $externalOrderId,
            ],
            [],
            true
        );
    }

    /**
     * @return array<string, mixed>
     */
    public function getWithdrawal(string $withdrawalId): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($withdrawalId, 'withdrawal_id');

        return $this->request('GET', '/v1/withdrawals/' . Paymos_GF_Validation::encodePathSegment($cleanId), null, [], true);
    }

    /**
     * @param array<string, mixed> $filters
     * @return array<string, mixed>
     */
    public function listWithdrawals(array $filters = []): array
    {
        return $this->request('GET', '/v1/withdrawals', null, $filters, true);
    }

    /**
     * @return array<string, mixed>
     */
    public function cancelWithdrawal(string $withdrawalId, string $reason): array
    {
        $cleanId = Paymos_GF_Validation::validateResourceId($withdrawalId, 'withdrawal_id');
        $cleanReason = self::validateCancellationReason($reason);

        return $this->request(
            'POST',
            '/v1/withdrawals/' . Paymos_GF_Validation::encodePathSegment($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
    }

    // -------------------------------------------------------------------------
    // Cursor pagination helper (contract.json pagination rules)
    // -------------------------------------------------------------------------

    /**
     * @param callable(array<string, mixed>): array<string, mixed> $pageFetcher
     * @param array<string, mixed>                                 $filters
     * @return \Generator<int, array<string, mixed>>
     */
    public function iteratePages(
        callable $pageFetcher,
        array $filters = [],
        int $maxPages = self::DEFAULT_MAX_PAGES
    ): \Generator {
        $boundedMax = max(1, min(1000, $maxPages));
        $seenCursors = [];
        $currentFilters = $filters;

        for ($pageIndex = 0; $pageIndex < $boundedMax; $pageIndex++) {
            $page = $pageFetcher($currentFilters);
            yield $page;

            $nextCursor = $page['next_cursor'] ?? null;
            if (!is_string($nextCursor) || trim($nextCursor) === '') {
                break;
            }
            if (isset($seenCursors[$nextCursor])) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'repeated_cursor',
                        'Pagination aborted due to repeated next_cursor value.'
                    )
                );
            }
            $seenCursors[$nextCursor] = true;
            $currentFilters['cursor'] = $nextCursor;
        }
    }

    // -------------------------------------------------------------------------
    // Transport execution & hardening
    // -------------------------------------------------------------------------

    /**
     * Build hardened WordPress wp_remote_request() arguments (sslverify=true, redirection=0, 1 MiB cap).
     *
     * @param array<string, string> $headers
     * @return array<string, mixed>
     */
    public function buildWpRequestArgs(string $method, array $headers, string $body): array
    {
        return [
            'method'              => strtoupper($method),
            'timeout'             => $this->timeoutSeconds,
            'redirection'         => 0,
            'sslverify'           => true,
            'blocking'            => true,
            'decompress'          => false,
            'headers'             => $headers,
            'body'                => $body,
            'data_format'         => 'body',
            'limit_response_size' => self::MAX_RESPONSE_BYTES + 1,
            'reject_unsafe_urls'  => !$this->allowLoopback,
        ];
    }

    /**
     * Build hardened cURL options (TLS 1.2+, redirects disabled, strict peer/host verification).
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        if (!defined('CURLOPT_URL')) {
            return [];
        }

        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }
        $isHttpLoopback = $this->allowLoopback && str_starts_with($this->baseUrl, 'http://');
        if ($isHttpLoopback) {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'http';
                if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                    $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'http';
                }
            } elseif (defined('CURLPROTO_HTTP')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTP;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTP;
                }
            }
        } else {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'https';
                if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                    $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
                }
            } elseif (defined('CURLPROTO_HTTPS')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
                }
            }
        }
        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, mixed>      $queryParams
     * @return array<int|string, mixed>
     * @throws InvalidArgumentException|Paymos_GF_Api_Exception
     */
    private function request(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated,
        bool $expectListResponse = false
    ): array {
        $upperMethod = strtoupper(trim($method));
        $validPath = Paymos_GF_Validation::validateApiPath($path);
        $query = Paymos_GF_Signer::canonicalizeQuery($queryParams);
        $body = $payload !== null
            ? json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
            : '';

        if ($authenticated) {
            if (!$this->hasCredentials() || $this->keyMeta === null) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        401,
                        'missing_api_credentials',
                        'Paymos API credentials are not configured.'
                    )
                );
            }
            Paymos_GF_Signer::validateKeyForRoute($this->keyMeta, $validPath);
        } elseif (!Paymos_GF_Signer::isUnsignedRoute($validPath)) {
            throw new InvalidArgumentException('Only GET /v1/time may be invoked without HMAC-SHA256 signing.');
        }

        $url = $this->baseUrl . $validPath . $query;
        $attempt = 0;

        while (true) {
            $headers = [
                'Accept'          => 'application/json',
                'Accept-Encoding' => 'identity',
                'User-Agent'      => Paymos_GF_Catalog::userAgent(),
            ];

            if ($body !== '') {
                $headers['Content-Type'] = 'application/json; charset=utf-8';
            } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
                $headers['Content-Length'] = '0';
            }

            if ($authenticated) {
                $timestamp = ($this->clock)();
                $signed = Paymos_GF_Signer::signRequest(
                    $this->apiKey,
                    $this->apiSecret,
                    $timestamp,
                    $upperMethod,
                    $validPath,
                    $query,
                    $body
                );
                $headers[Paymos_GF_Catalog::AUTHORIZATION_HEADER] = $signed['headers'][Paymos_GF_Catalog::AUTHORIZATION_HEADER];
                $headers[Paymos_GF_Catalog::REQUEST_TIMESTAMP_HEADER] = $signed['headers'][Paymos_GF_Catalog::REQUEST_TIMESTAMP_HEADER];
            }

            $responseHeaders = [];
            try {
                if ($this->transport !== null) {
                    $result = ($this->transport)($upperMethod, $url, $headers, $body);
                    $status = (int) ($result['status'] ?? 0);
                    $rawBody = (string) ($result['body'] ?? '');
                    if (isset($result['headers']) && is_array($result['headers'])) {
                        foreach ($result['headers'] as $hk => $hv) {
                            if (is_string($hk) && is_scalar($hv)) {
                                $responseHeaders[strtolower(trim($hk))] = trim((string) $hv);
                            }
                        }
                    }
                    if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
                        throw new Paymos_GF_Api_Exception(
                            Paymos_GF_Problem_Details::create(
                                502,
                                'response_too_large',
                                'Upstream API response exceeded the 1 MiB safety limit.'
                            )
                        );
                    }
                } elseif ($this->useWpHttp && function_exists('wp_remote_request')) {
                    [$status, $rawBody, $responseHeaders] = $this->executeWordPressHttp($upperMethod, $url, $headers, $body);
                } elseif (function_exists('curl_init')) {
                    [$status, $rawBody, $responseHeaders] = $this->executeCurl(
                        $this->buildCurlOptions($upperMethod, $url, $headers, $body)
                    );
                } else {
                    [$status, $rawBody, $responseHeaders] = $this->executeStream($upperMethod, $url, $headers, $body);
                }
            } catch (Paymos_GF_Api_Exception $e) {
                if (
                    $e->getErrorCode() === 'upstream_transport_error'
                    && $attempt < $this->maxRetries
                    && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)
                ) {
                    $this->sleepBeforeRetry($attempt, null);
                    $attempt++;
                    continue;
                }
                throw $e;
            }

            if ($status >= 300 && $status < 400) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'redirect_blocked',
                        'Upstream HTTP redirects are not permitted.'
                    )
                );
            }

            if (isset($responseHeaders['content-encoding'])) {
                $encoding = strtolower(trim($responseHeaders['content-encoding']));
                if ($encoding !== '' && $encoding !== 'identity') {
                    throw new Paymos_GF_Api_Exception(
                        Paymos_GF_Problem_Details::create(
                            502,
                            'unsupported_content_encoding',
                            'Upstream API returned an unexpected compressed Content-Encoding.'
                        )
                    );
                }
            }

            if (
                $status === 429
                && $attempt < $this->maxRetries
                && in_array($upperMethod, self::RATE_LIMIT_RETRY_METHODS, true)
            ) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders, ($this->clock)()));
                $attempt++;
                continue;
            }

            if (
                $status >= 500
                && $status <= 599
                && $attempt < $this->maxRetries
                && in_array($upperMethod, self::IDEMPOTENT_RETRY_METHODS, true)
            ) {
                $this->sleepBeforeRetry($attempt, self::parseRetryAfterMs($responseHeaders, ($this->clock)()));
                $attempt++;
                continue;
            }

            if ($status < 200 || $status >= 300) {
                $explicitSecrets = array_values(array_filter([$this->apiKey, $this->apiSecret]));
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::fromUpstream($status, $rawBody, $explicitSecrets)
                );
            }

            if (trim($rawBody) === '') {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'empty_upstream_response',
                        'Paymos API returned an empty response body.'
                    )
                );
            }

            if (preg_match('//u', $rawBody) !== 1) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'invalid_upstream_json',
                        'Paymos API returned non-UTF-8 response bytes.'
                    )
                );
            }

            try {
                $rawShape = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'invalid_upstream_json',
                        'Paymos API returned malformed JSON.'
                    )
                );
            }

            if ($expectListResponse) {
                if (!is_array($rawShape) || !is_array($decoded) || !array_is_list($decoded)) {
                    throw new Paymos_GF_Api_Exception(
                        Paymos_GF_Problem_Details::create(
                            502,
                            'invalid_upstream_payload',
                            'Paymos API returned a non-list JSON payload.'
                        )
                    );
                }
            } elseif (!$rawShape instanceof \stdClass || !is_array($decoded)) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'invalid_upstream_payload',
                        'Paymos API returned a non-object JSON payload.'
                    )
                );
            }

            return $decoded;
        }
    }

    /**
     * @param array<string, string> $headers
     * @return array{0:int, 1:string, 2:array<string, string>}
     * @throws Paymos_GF_Api_Exception
     */
    private function executeWordPressHttp(string $method, string $url, array $headers, string $body): array
    {
        $args = $this->buildWpRequestArgs($method, $headers, $body);
        $response = wp_remote_request($url, $args);

        if (function_exists('is_wp_error') && is_wp_error($response)) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'HTTPS transport error while contacting Paymos API.'
                )
            );
        }
        if (!is_array($response)) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'Unexpected response envelope from WordPress HTTP transport.'
                )
            );
        }

        $status = function_exists('wp_remote_retrieve_response_code')
            ? (int) wp_remote_retrieve_response_code($response)
            : (int) ($response['response']['code'] ?? 0);
        $rawBody = function_exists('wp_remote_retrieve_body')
            ? (string) wp_remote_retrieve_body($response)
            : (string) ($response['body'] ?? '');

        if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'response_too_large',
                    'Upstream API response exceeded the 1 MiB safety limit.'
                )
            );
        }

        $responseHeaders = [];
        $rawHeaders = function_exists('wp_remote_retrieve_headers')
            ? wp_remote_retrieve_headers($response)
            : ($response['headers'] ?? []);
        if (is_object($rawHeaders) && method_exists($rawHeaders, 'getAll')) {
            $rawHeaders = $rawHeaders->getAll();
        }
        if (is_iterable($rawHeaders)) {
            foreach ($rawHeaders as $name => $value) {
                if (!is_string($name)) {
                    continue;
                }
                if (is_array($value)) {
                    $value = implode(', ', array_map('strval', $value));
                }
                if (is_scalar($value)) {
                    $responseHeaders[strtolower(trim($name))] = trim((string) $value);
                }
            }
        }

        return [$status, $rawBody, $responseHeaders];
    }

    /**
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string, 2:array<string, string>}
     * @throws Paymos_GF_Api_Exception
     */
    private function executeCurl(array $options): array
    {
        $ch = curl_init();
        if ($ch === false) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'transport_init_failed',
                    'Failed to initialize HTTPS client.'
                )
            );
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;
        $responseHeaders = [];

        $options[CURLOPT_HEADERFUNCTION] = static function ($handle, string $headerLine) use (&$responseHeaders): int {
            $len = strlen($headerLine);
            $colonPos = strpos($headerLine, ':');
            if ($colonPos !== false) {
                $hName = strtolower(trim(substr($headerLine, 0, $colonPos)));
                $hVal = trim(substr($headerLine, $colonPos + 1));
                if ($hName !== '') {
                    $responseHeaders[$hName] = $hVal;
                }
            }

            return $len;
        };

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $len = strlen($chunk);
            if ($bytesReceived + $len > self::MAX_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $len;

            return $len;
        };

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        if (\PHP_VERSION_ID < 80500) {
            curl_close($ch);
        }

        if ($overflowed) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'response_too_large',
                    'Upstream API response exceeded the 1 MiB safety limit.'
                )
            );
        }
        if ($ok === false || $errno !== 0) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'HTTPS transport error while contacting Paymos API.'
                )
            );
        }

        return [$status, $buffer, $responseHeaders];
    }

    /**
     * @param array<string, string> $headers
     * @return array{0:int, 1:string, 2:array<string, string>}
     * @throws Paymos_GF_Api_Exception
     */
    private function executeStream(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        $hasConnection = false;
        foreach ($headers as $name => $value) {
            if (Paymos_GF_Redactor::containsControlChar($name) || Paymos_GF_Redactor::containsControlChar($value)) {
                throw new InvalidArgumentException('HTTP header contains invalid control characters.');
            }
            if (strtolower(trim($name)) === 'connection') {
                $hasConnection = true;
            }
            $headerLines[] = $name . ': ' . $value;
        }
        if (!$hasConnection) {
            $headerLines[] = 'Connection: close';
        }

        $sslOptions = [
            'verify_peer'      => true,
            'verify_peer_name' => true,
        ];
        if (defined('STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT')) {
            $crypto = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            if (defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')) {
                $crypto |= STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
            }
            $sslOptions['crypto_method'] = $crypto;
        }

        $context = stream_context_create([
            'http' => [
                'method'           => $method,
                'header'           => implode("\r\n", $headerLines),
                'content'          => $body,
                'timeout'          => $this->timeoutSeconds,
                'ignore_errors'    => true,
                'follow_location'  => 0,
                'max_redirects'    => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => $sslOptions,
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'HTTPS transport error while contacting Paymos API.'
                )
            );
        }

        $rawBody = stream_get_contents($stream, self::MAX_RESPONSE_BYTES + 1);
        $meta = stream_get_meta_data($stream);
        fclose($stream);

        if (!empty($meta['timed_out'])) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'HTTPS transport timed out while reading response from Paymos API.'
                )
            );
        }

        if (!is_string($rawBody)) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'upstream_transport_error',
                    'Failed reading response from Paymos API.'
                )
            );
        }
        if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'response_too_large',
                    'Upstream API response exceeded the 1 MiB safety limit.'
                )
            );
        }

        $status = 0;
        $responseHeaders = [];
        $wrapperData = $meta['wrapper_data'] ?? [];
        if (is_array($wrapperData)) {
            foreach ($wrapperData as $line) {
                if (!is_string($line)) {
                    continue;
                }
                if (preg_match('/\AHTTP\/\d(?:\.\d)?\s+(\d{3})\b/', $line, $m) === 1) {
                    $status = (int) $m[1];
                } elseif (str_contains($line, ':')) {
                    [$hName, $hVal] = explode(':', $line, 2);
                    $responseHeaders[strtolower(trim($hName))] = trim($hVal);
                }
            }
        }

        return [$status, $rawBody, $responseHeaders];
    }

    private function sleepBeforeRetry(int $attempt, ?int $retryAfterMs): void
    {
        $backoffMs = $this->baseDelayMs * (1 << $attempt);
        $delayMs = $retryAfterMs !== null ? min(15000, max(0, $retryAfterMs)) : $backoffMs;
        ($this->sleeper)($delayMs);
    }

    /**
     * Parse RFC 9110 Retry-After header (delta-seconds or HTTP-date) into milliseconds.
     *
     * @param array<string, string> $headers
     */
    public static function parseRetryAfterMs(array $headers, ?int $nowSeconds = null): ?int
    {
        foreach ($headers as $name => $value) {
            if (strtolower(trim($name)) !== 'retry-after') {
                continue;
            }
            $trimmed = trim($value);
            if ($trimmed === '') {
                return null;
            }
            if (preg_match('/\A(?:0|[1-9][0-9]{0,5})\z/', $trimmed) === 1) {
                return min(15000, ((int) $trimmed) * 1000);
            }
            // RFC 9110 §5.6.7 HTTP-date (IMF-fixdate / RFC 850 / asctime)
            $utc = new \DateTimeZone('UTC');
            $formats = [
                'D, d M Y H:i:s \G\M\T',
                'l, d-M-y H:i:s \G\M\T',
                'D M j H:i:s Y',
            ];
            foreach ($formats as $fmt) {
                $dt = \DateTimeImmutable::createFromFormat('!' . $fmt, $trimmed, $utc);
                $errors = \DateTimeImmutable::getLastErrors();
                $hasErrors = is_array($errors) && (($errors['warning_count'] ?? 0) > 0 || ($errors['error_count'] ?? 0) > 0);
                if ($dt instanceof \DateTimeImmutable && !$hasErrors) {
                    $now = $nowSeconds ?? time();
                    $deltaSec = max(0, $dt->getTimestamp() - $now);

                    return min(15000, $deltaSec * 1000);
                }
            }
        }

        return null;
    }

    /**
     * @throws InvalidArgumentException
     */
    private static function validateCancellationReason(string $reason): string
    {
        if (Paymos_GF_Redactor::containsControlChar($reason)) {
            throw new InvalidArgumentException('Cancellation reason must not contain control characters or invalid UTF-8.');
        }
        $clean = trim($reason);
        $codepoints = Paymos_GF_Redactor::utf8Length($clean);
        $utf16Units = Paymos_GF_Redactor::utf16Length($clean);
        if ($clean === '' || $codepoints < 1 || $codepoints > 500 || $utf16Units > 500) {
            throw new InvalidArgumentException('Cancellation reason must be between 1 and 500 codepoints.');
        }

        return $clean;
    }

    /**
     * @param array<string, mixed> $response
     * @throws Paymos_GF_Api_Exception
     */
    private static function assertSafeResponseCheckoutUrl(array $response, bool $required): void
    {
        if (!array_key_exists('payment_url', $response) || $response['payment_url'] === null) {
            if ($required) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'untrusted_checkout_url',
                        'Paymos API response is missing a verified Hosted Checkout payment_url.'
                    )
                );
            }

            return;
        }

        if (!is_string($response['payment_url'])) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'untrusted_checkout_url',
                    'Paymos API returned a non-string Hosted Checkout payment_url.'
                )
            );
        }

        if ($response['payment_url'] === '') {
            if ($required) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'untrusted_checkout_url',
                        'Paymos API response is missing a verified Hosted Checkout payment_url.'
                    )
                );
            }

            return;
        }

        try {
            $urlInvoiceId = Paymos_GF_Validation::extractCheckoutInvoiceId($response['payment_url']);
        } catch (InvalidArgumentException) {
            throw new Paymos_GF_Api_Exception(
                Paymos_GF_Problem_Details::create(
                    502,
                    'untrusted_checkout_url',
                    'Paymos API returned an untrusted Hosted Checkout URL.'
                )
            );
        }

        if (isset($response['invoice_id']) && is_string($response['invoice_id']) && trim($response['invoice_id']) !== '') {
            if (!hash_equals(trim($response['invoice_id']), $urlInvoiceId)) {
                throw new Paymos_GF_Api_Exception(
                    Paymos_GF_Problem_Details::create(
                        502,
                        'untrusted_checkout_url',
                        'Paymos API Hosted Checkout URL does not match the returned invoice_id.'
                    )
                );
            }
        }
    }
}
