<?php

/**
 * Paymos Payments for Gravity Forms — Canonical Catalog.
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
 * Canonical Paymos Merchant API v1 constants and catalogs:
 * - Single shared API host (https://api.paymos.io) for both Production and Sandbox
 * - 4 stablecoins (USDT, USDC, USD1, DAI; 2dp) kept strictly separate from gold-backed XAUT (6dp)
 * - 13 mainnet deposit networks vs 11 withdrawal / Payment Channel networks (NEAR & SUI deposit-only)
 * - 45 ISO 4217 fiat invoicing currencies (0dp, 2dp, 3dp)
 * - 9 canonical InvoiceStatus values and 18 canonical webhook event types
 * - Honest fee constants (1.0% standard, 0.3% on request for high-volume merchants, 0% Paymos withdrawal commission)
 */
final class Paymos_GF_Catalog
{
    public const PLUGIN_VERSION = '1.0.0';
    public const PLUGIN_SLUG = 'gravityforms-paymos';
    public const USER_AGENT_PREFIX = 'paymos-gravityforms/';

    /** Single shared Merchant API v1 host for both Production and Sandbox. */
    public const API_BASE_URL = 'https://api.paymos.io';

    /** Strict Hosted Checkout allowlist hosts and path prefixes. */
    public const CHECKOUT_HOSTS = [
        'checkout.paymos.io',
        'pay.paymos.io',
    ];
    public const CHECKOUT_INVOICE_PREFIX = 'https://checkout.paymos.io/invoice/';
    public const PAY_INVOICE_PREFIX = 'https://pay.paymos.io/i/';

    /** Canonical HTTP headers and auth scheme. */
    public const AUTHORIZATION_HEADER = 'Authorization';
    public const AUTHORIZATION_SCHEME = 'HMAC-SHA256';
    public const AUTHORIZATION_SCHEME_PREFIX = 'HMAC-SHA256 ';
    public const REQUEST_TIMESTAMP_HEADER = 'X-Request-Timestamp';
    public const WEBHOOK_SIGNATURE_HEADER = 'X-Webhook-Signature';

    /** RFC 9457 Problem Details constants. */
    public const PROBLEM_CONTENT_TYPE = 'application/problem+json; charset=utf-8';
    public const ERROR_CODES_DOCS_URL = 'https://paymos.io/docs/errors/codes';
    public const PROBLEM_TYPE_PREFIX = 'https://paymos.io/docs/errors/codes#';

    /** Operational defaults and limits. */
    public const DEFAULT_TIMEOUT_SECONDS = 15;
    public const MIN_TIMEOUT_SECONDS = 5;
    public const MAX_TIMEOUT_SECONDS = 60;
    public const DEFAULT_MAX_RETRIES = 2;
    public const DEFAULT_BASE_DELAY_MS = 150;
    public const DEFAULT_MAX_PAGES = 100;
    public const MAX_RESPONSE_BYTES = 1048576; // 1 MiB
    public const MAX_WEBHOOK_BODY_BYTES = 1048576; // 1 MiB
    public const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
    public const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
    public const MAX_WEBHOOK_TOLERANCE_SECONDS = 86400;
    public const MAX_UNIX_TIMESTAMP = 999999999999;
    public const MAX_URL_LENGTH = 2048;

    /** Canonical fee percentages (decimal strings). */
    public const FEE_STANDARD_PERCENT = '1.0';
    public const FEE_ON_REQUEST_MIN_PERCENT = '0.3';
    public const WITHDRAWAL_COMMISSION_PERCENT = '0';

    /**
     * Strict 8-field allowlist for POST /v1/invoices.
     *
     * @var list<string>
     */
    public const INVOICE_CREATE_ALLOWED_FIELDS = [
        'project_id',
        'amount',
        'currency',
        'external_order_id',
        'network',
        'customer_fee_percent',
        'client_id',
        'products',
    ];

    /**
     * Strict 2-field allowlist for POST /v1/payment-channels (never accepts network).
     *
     * @var list<string>
     */
    public const PAYMENT_CHANNEL_CREATE_ALLOWED_FIELDS = [
        'project_id',
        'external_id',
    ];

    /**
     * Strict 5-field allowlist for POST /v1/withdrawals.
     *
     * @var list<string>
     */
    public const WITHDRAWAL_CREATE_ALLOWED_FIELDS = [
        'destination_address',
        'network',
        'currency',
        'amount',
        'external_order_id',
    ];

    /**
     * Strict 4-field allowlist for product line items inside POST /v1/invoices.
     *
     * @var list<string>
     */
    public const INVOICE_PRODUCT_ALLOWED_FIELDS = [
        'title',
        'quantity',
        'unit_amount',
        'description',
    ];

    /**
     * 4 supported stablecoins (2 invoice decimal places).
     *
     * @var list<string>
     */
    public const STABLECOINS = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
    ];

    /**
     * 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
     *
     * @var list<string>
     */
    public const GOLD_BACKED_ASSETS = [
        'XAUT',
    ];

    /**
     * All 5 supported settlement crypto assets: 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT.
     *
     * @var list<string>
     */
    public const CRYPTO_CURRENCIES = [
        'USDT',
        'USDC',
        'USD1',
        'DAI',
        'XAUT',
    ];

    /**
     * Exact invoice decimal places per supported settlement crypto asset.
     *
     * @var array<string, int>
     */
    public const CRYPTO_MINOR_UNITS = [
        'USDT' => 2,
        'USDC' => 2,
        'USD1' => 2,
        'DAI'  => 2,
        'XAUT' => 6,
    ];

    /**
     * 13 mainnet networks supported for incoming invoice deposits.
     *
     * @var list<string>
     */
    public const DEPOSIT_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'NEAR',
        'SUI',
        'PLASMA',
    ];

    /**
     * 11 mainnet networks supported for outgoing withdrawals and Payment Channels
     * (NEAR and SUI are deposit-only).
     *
     * @var list<string>
     */
    public const WITHDRAWAL_NETWORKS = [
        'TRC20',
        'ERC20',
        'BEP20',
        'POLYGON',
        'ARBITRUM',
        'OPTIMISM',
        'BASE',
        'TON',
        'AVAX',
        'SOL',
        'PLASMA',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_NETWORKS = self::WITHDRAWAL_NETWORKS;

    /**
     * 2 deposit-only mainnet networks (not available for withdrawals or Payment Channels).
     *
     * @var list<string>
     */
    public const DEPOSIT_ONLY_NETWORKS = [
        'NEAR',
        'SUI',
    ];

    /**
     * Display metadata for the 13 supported mainnet deposit networks.
     *
     * @var array<string, array{display_name:string, address_group:string, deposit_only:bool}>
     */
    public const NETWORK_METADATA = [
        'TRC20'    => ['display_name' => 'Tron', 'address_group' => 'Tron', 'deposit_only' => false],
        'ERC20'    => ['display_name' => 'Ethereum', 'address_group' => 'EVM', 'deposit_only' => false],
        'BEP20'    => ['display_name' => 'BNB Smart Chain', 'address_group' => 'EVM', 'deposit_only' => false],
        'POLYGON'  => ['display_name' => 'Polygon', 'address_group' => 'EVM', 'deposit_only' => false],
        'ARBITRUM' => ['display_name' => 'Arbitrum', 'address_group' => 'EVM', 'deposit_only' => false],
        'OPTIMISM' => ['display_name' => 'Optimism', 'address_group' => 'EVM', 'deposit_only' => false],
        'BASE'     => ['display_name' => 'Base', 'address_group' => 'EVM', 'deposit_only' => false],
        'TON'      => ['display_name' => 'TON', 'address_group' => 'TON', 'deposit_only' => false],
        'AVAX'     => ['display_name' => 'Avalanche', 'address_group' => 'EVM', 'deposit_only' => false],
        'SOL'      => ['display_name' => 'Solana', 'address_group' => 'Solana', 'deposit_only' => false],
        'NEAR'     => ['display_name' => 'NEAR', 'address_group' => 'NEAR', 'deposit_only' => true],
        'SUI'      => ['display_name' => 'Sui', 'address_group' => 'Sui', 'deposit_only' => true],
        'PLASMA'   => ['display_name' => 'Plasma', 'address_group' => 'EVM', 'deposit_only' => false],
    ];

    /**
     * Exact 45 ISO 4217 fiat invoicing currencies and their minor-unit decimal places:
     * 4 zero-decimal, 2 three-decimal, and 39 two-decimal currencies.
     *
     * @var array<string, int>
     */
    public const FIAT_MINOR_UNITS = [
        // 0 decimal places (4)
        'JPY' => 0,
        'KRW' => 0,
        'VND' => 0,
        'CLP' => 0,
        // 3 decimal places (2)
        'BHD' => 3,
        'KWD' => 3,
        // 2 decimal places (39)
        'USD' => 2,
        'EUR' => 2,
        'GBP' => 2,
        'CHF' => 2,
        'CAD' => 2,
        'AUD' => 2,
        'NZD' => 2,
        'PLN' => 2,
        'CZK' => 2,
        'DKK' => 2,
        'SEK' => 2,
        'NOK' => 2,
        'HUF' => 2,
        'RUB' => 2,
        'UAH' => 2,
        'GEL' => 2,
        'CNY' => 2,
        'HKD' => 2,
        'INR' => 2,
        'IDR' => 2,
        'MYR' => 2,
        'PHP' => 2,
        'THB' => 2,
        'PKR' => 2,
        'SGD' => 2,
        'BRL' => 2,
        'MXN' => 2,
        'ARS' => 2,
        'TRY' => 2,
        'AED' => 2,
        'ILS' => 2,
        'NGN' => 2,
        'ZAR' => 2,
        'BDT' => 2,
        'BMD' => 2,
        'LKR' => 2,
        'MMK' => 2,
        'SAR' => 2,
        'TWD' => 2,
    ];

    /**
     * All 9 exact wire InvoiceStatus values.
     *
     * @var list<string>
     */
    public const INVOICE_STATUSES = [
        'awaiting_client',
        'awaiting_payment',
        'confirming',
        'underpaid_waiting',
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /**
     * Invoice status lifecycle categories.
     *
     * @var array<string, string>
     */
    public const INVOICE_STATUS_CATEGORIES = [
        'awaiting_client'   => 'open',
        'awaiting_payment'  => 'open',
        'confirming'        => 'open',
        'underpaid_waiting' => 'open',
        'paid'              => 'settled',
        'paid_over'         => 'settled',
        'underpaid'         => 'failed',
        'expired'           => 'failed',
        'cancelled'         => 'failed',
    ];

    /** @var list<string> */
    public const TERMINAL_INVOICE_STATUSES = [
        'paid',
        'paid_over',
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var list<string> */
    public const SETTLED_INVOICE_STATUSES = [
        'paid',
        'paid_over',
    ];

    /** @var list<string> */
    public const FAILED_INVOICE_STATUSES = [
        'underpaid',
        'expired',
        'cancelled',
    ];

    /** @var list<string> */
    public const WITHDRAWAL_STATUSES = [
        'created',
        'pending_review',
        'signed',
        'cancelling',
        'completed',
        'failed',
        'cancelled',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_STATUSES = [
        'active',
        'blocked',
        'provisioning',
    ];

    /** @var list<string> */
    public const PAYMENT_CHANNEL_DEPOSIT_STATUSES = [
        'confirming',
        'reorged',
        'confirmed',
    ];

    /**
     * 9 canonical invoice webhook events.
     *
     * @var list<string>
     */
    public const INVOICE_WEBHOOK_EVENTS = [
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
    ];

    /**
     * 3 canonical payment channel webhook events.
     *
     * @var list<string>
     */
    public const PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
    ];

    /**
     * 6 canonical withdrawal webhook events (invoice refunds emit withdrawal.* with data.type = "refund").
     *
     * @var list<string>
     */
    public const WITHDRAWAL_WEBHOOK_EVENTS = [
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /**
     * All 18 canonical Paymos webhook event types.
     *
     * @var list<string>
     */
    public const WEBHOOK_EVENTS = [
        // Invoice (9)
        'invoice.awaiting_payment',
        'invoice.confirming',
        'invoice.underpaid_waiting',
        'invoice.paid',
        'invoice.paid_over',
        'invoice.underpaid',
        'invoice.expired',
        'invoice.cancelled',
        'invoice.paid_late',
        // Payment channel (3)
        'payment_channel.deposit.confirming',
        'payment_channel.deposit.confirmed',
        'payment_channel.deposit.reorged',
        // Withdrawal (6)
        'withdrawal.created',
        'withdrawal.processing',
        'withdrawal.completed',
        'withdrawal.failed',
        'withdrawal.cancelled',
        'withdrawal.completion_rewound',
    ];

    /** @var list<string> */
    public const REFUND_MODES = [
        'full',
        'overpayment',
    ];

    /** @var list<string> */
    public const REFUND_FORBIDDEN_FIELDS = [
        'amount',
        'currency',
        'network',
        'destination_address',
        'address',
        'parts',
    ];

    /** @var list<string> */
    public const SANDBOX_INVOICE_STAGES = [
        'paid',
        'overpaid',
        'underpay',
        'cancel',
    ];

    /** @var list<string> */
    public const SANDBOX_REFUND_STATUSES = [
        'completed',
        'failed',
        'cancelled',
    ];

    /** @var list<string> */
    public const SANDBOX_CHANNEL_DEPOSIT_STAGES = [
        'confirming',
        'reorged',
        'confirmed',
    ];

    /**
     * Canonical HTTP error categories from Paymos SDK contract.
     *
     * @var array<int, string>
     */
    public const HTTP_ERROR_CATEGORIES = [
        400 => 'validation',
        401 => 'authentication',
        403 => 'permission',
        404 => 'not_found',
        409 => 'conflict',
        410 => 'gone',
        429 => 'rate_limit',
        500 => 'server',
        503 => 'unavailable',
    ];

    /**
     * Safe HTTP status titles for RFC 9457 Problem Details.
     *
     * @var array<int, string>
     */
    public const HTTP_STATUS_TITLES = [
        400 => 'Bad Request',
        401 => 'Unauthorized',
        403 => 'Forbidden',
        404 => 'Not Found',
        405 => 'Method Not Allowed',
        409 => 'Conflict',
        410 => 'Gone',
        413 => 'Payload Too Large',
        415 => 'Unsupported Media Type',
        422 => 'Unprocessable Content',
        429 => 'Too Many Requests',
        500 => 'Internal Server Error',
        502 => 'Bad Gateway',
        503 => 'Service Unavailable',
        504 => 'Gateway Timeout',
    ];

    public static function userAgent(): string
    {
        return self::USER_AGENT_PREFIX . self::PLUGIN_VERSION;
    }

    /**
     * @return list<string>
     */
    public static function fiatCurrencies(): array
    {
        return array_keys(self::FIAT_MINOR_UNITS);
    }

    /**
     * @return list<string>
     */
    public static function supportedCurrencies(): array
    {
        return array_merge(array_keys(self::FIAT_MINOR_UNITS), self::CRYPTO_CURRENCIES);
    }

    /**
     * Return true iff $currency is one of the 4 Paymos stablecoins (never XAUT).
     */
    public static function isStablecoin(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::STABLECOINS, true);
    }

    /**
     * Return true iff $currency is gold-backed XAUT.
     */
    public static function isGoldBackedAsset(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::GOLD_BACKED_ASSETS, true);
    }

    /**
     * Return true iff $currency is one of the 5 supported settlement crypto assets.
     */
    public static function isCryptoCurrency(mixed $currency): bool
    {
        return is_string($currency) && in_array($currency, self::CRYPTO_CURRENCIES, true);
    }

    /**
     * Return true iff $currency is one of the 45 supported ISO 4217 fiat codes.
     */
    public static function isFiatCurrency(mixed $currency): bool
    {
        return is_string($currency) && array_key_exists($currency, self::FIAT_MINOR_UNITS);
    }

    /**
     * Return true iff $currency is in Paymos's 50-currency allowlist (45 fiats + 4 stablecoins + XAUT).
     */
    public static function isSupportedCurrency(mixed $currency): bool
    {
        return self::isFiatCurrency($currency) || self::isCryptoCurrency($currency);
    }

    /**
     * Return exact invoice decimal places for $currency, or null if unsupported.
     */
    public static function currencyMinorUnits(mixed $currency): ?int
    {
        if (!is_string($currency)) {
            return null;
        }
        if (array_key_exists($currency, self::FIAT_MINOR_UNITS)) {
            return self::FIAT_MINOR_UNITS[$currency];
        }
        if (array_key_exists($currency, self::CRYPTO_MINOR_UNITS)) {
            return self::CRYPTO_MINOR_UNITS[$currency];
        }

        return null;
    }

    /**
     * Classify a currency code as 'stablecoin', 'gold_backed', 'fiat', or 'unknown'.
     */
    public static function assetKind(mixed $currency): string
    {
        if (self::isStablecoin($currency)) {
            return 'stablecoin';
        }
        if (self::isGoldBackedAsset($currency)) {
            return 'gold_backed';
        }
        if (self::isFiatCurrency($currency)) {
            return 'fiat';
        }

        return 'unknown';
    }

    public static function isDepositNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_NETWORKS, true);
    }

    public static function isWithdrawalNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::WITHDRAWAL_NETWORKS, true);
    }

    public static function isPaymentChannelNetwork(mixed $network): bool
    {
        return self::isWithdrawalNetwork($network);
    }

    public static function isDepositOnlyNetwork(mixed $network): bool
    {
        return is_string($network) && in_array($network, self::DEPOSIT_ONLY_NETWORKS, true);
    }

    public static function isInvoiceStatus(mixed $status): bool
    {
        return is_string($status) && in_array($status, self::INVOICE_STATUSES, true);
    }

    public static function invoiceStatusCategory(mixed $status): string
    {
        if (!is_string($status)) {
            return 'unknown';
        }

        return self::INVOICE_STATUS_CATEGORIES[$status] ?? 'unknown';
    }

    public static function isWebhookEvent(mixed $eventType): bool
    {
        return is_string($eventType) && in_array($eventType, self::WEBHOOK_EVENTS, true);
    }

    public static function httpErrorCategory(int $status): ?string
    {
        return self::HTTP_ERROR_CATEGORIES[$status] ?? null;
    }

    public static function defaultStatusTitle(int $status): string
    {
        return self::HTTP_STATUS_TITLES[$status] ?? ($status >= 500 ? 'Internal Server Error' : 'Bad Request');
    }
}
