<?php

/**
 * Paymos Payments for Gravity Forms — GFPaymentAddOn Integration.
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
 * Atomic per-event deduplication store backed by WordPress add_option() uniqueness
 * (MySQL UNIQUE index on wp_options.option_name) with atomic TTL expiration reclaim
 * and bounded cleanup.
 */
final class Paymos_GF_Event_Dedup_Store
{
    public const EVENT_OPTION_PREFIX = 'gf_paymos_evt_';
    public const INDEX_OPTION_NAME = 'gf_paymos_evt_index';
    public const MAX_ENTRIES = 2000;
    public const TTL_SECONDS = 604800; // 7 days

    /** @var array<string, int> */
    private array $memory = [];
    private bool $useWordPressOptions;

    public function __construct(?bool $useWordPressOptions = null)
    {
        $this->useWordPressOptions = $useWordPressOptions
            ?? (function_exists('add_option') && function_exists('get_option') && function_exists('delete_option'));
    }

    public static function eventOptionKey(string $eventId): string
    {
        return self::EVENT_OPTION_PREFIX . hash('sha256', $eventId);
    }

    /**
     * Strictly parse a positive integer option value across both native PHP int and
     * WordPress + MySQL LONGTEXT scalar string round-tripping (e.g. "101", "1700000030").
     * Rejects bools, floats, leading zeros, whitespace, negatives, and overflowing digits.
     */
    public static function parsePositiveOptionInt(mixed $value): ?int
    {
        if (is_int($value)) {
            return $value > 0 ? $value : null;
        }
        if (!is_string($value) || preg_match('/\A[1-9][0-9]{0,17}\z/', $value) !== 1) {
            return null;
        }
        $parsed = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);

        return is_int($parsed) ? $parsed : null;
    }

    /**
     * Atomically acquire a unique dedup slot for $eventId.
     *
     * Uses add_option(..., '', false) so concurrent requests race on the database UNIQUE
     * constraint on option_name; only ONE request receives true. Expired slots are reclaimed
     * atomically via delete_option + add_option.
     */
    public function acquire(string $eventId, ?int $now = null): bool
    {
        $ts = $now ?? time();
        $expiresAt = $ts + self::TTL_SECONDS;
        $key = self::eventOptionKey($eventId);

        if (!$this->useWordPressOptions) {
            if (isset($this->memory[$key]) && $this->memory[$key] >= $ts) {
                return false;
            }
            $this->memory[$key] = $expiresAt;
            if (count($this->memory) > self::MAX_ENTRIES) {
                asort($this->memory, SORT_NUMERIC);
                $this->memory = array_slice($this->memory, -self::MAX_ENTRIES, null, true);
            }

            return true;
        }

        if (add_option($key, $expiresAt, '', false)) {
            $this->trackForCleanup($key, $expiresAt, $ts);

            return true;
        }

        // Key exists: check whether it has expired (supporting MySQL string round-trip) and reclaim atomically.
        $existingExp = self::parsePositiveOptionInt(get_option($key, false));
        if ($existingExp !== null && $existingExp < $ts) {
            delete_option($key);
            if (add_option($key, $expiresAt, '', false)) {
                $this->trackForCleanup($key, $expiresAt, $ts);

                return true;
            }
        }

        return false;
    }

    /**
     * Release $eventId on transient processing failure so Paymos can retry webhook delivery cleanly.
     */
    public function release(string $eventId): void
    {
        $key = self::eventOptionKey($eventId);
        if (!$this->useWordPressOptions) {
            unset($this->memory[$key]);

            return;
        }
        delete_option($key);
    }

    /**
     * Best-effort bounded index cleanup so expired per-event options do not accumulate indefinitely.
     * Never affects the atomicity of per-event add_option().
     */
    private function trackForCleanup(string $key, int $expiresAt, int $now): void
    {
        if (!function_exists('update_option')) {
            return;
        }
        $index = get_option(self::INDEX_OPTION_NAME, []);
        if (!is_array($index)) {
            $index = [];
        }
        foreach ($index as $optKey => $exp) {
            if ($optKey === $key) {
                continue;
            }
            $expInt = self::parsePositiveOptionInt($exp);
            if (!is_string($optKey) || $expInt === null || $expInt < $now) {
                if (is_string($optKey) && str_starts_with($optKey, self::EVENT_OPTION_PREFIX)) {
                    delete_option($optKey);
                }
                unset($index[$optKey]);
            }
        }
        $index[$key] = $expiresAt;
        if (count($index) > self::MAX_ENTRIES) {
            asort($index, SORT_NUMERIC);
            $evictCount = count($index) - self::MAX_ENTRIES;
            $toEvict = array_slice($index, 0, $evictCount, true);
            foreach (array_keys($toEvict) as $evictKey) {
                if ($evictKey === $key) {
                    continue;
                }
                if (is_string($evictKey) && str_starts_with($evictKey, self::EVENT_OPTION_PREFIX)) {
                    delete_option($evictKey);
                }
                unset($index[$evictKey]);
            }
        }
        update_option(self::INDEX_OPTION_NAME, $index, false);
    }
}

if (class_exists('GFPaymentAddOn') && !class_exists('GF_Paymos_AddOn', false)) {
    /**
     * Gravity Forms Payment Add-On for Paymos Hosted Checkout and HMAC-SHA256 Webhooks.
     *
     * Security invariants:
     * - Write-only secret fields (api_secret, webhook_secret, previous_webhook_secret) are
     *   blanked in get_plugin_settings(), get_current_settings(), and get_settings_for_render(),
     *   so Gravity Forms never echoes raw secrets into admin HTML or System Reports.
     * - Hosted Checkout redirect strictly enforces POST /v1/invoices 8-field allowlist and verifies
     *   returned payment_url (and matching invoice_id) against checkout.paymos.io / pay.paymos.io.
     * - Webhook processing (?callback=gravityforms-paymos and POST /wp-json/paymos-gf/v1/webhook)
     *   enforces POST-only, RFC 9112 framing, identity-only Content-Encoding, 1 MiB streaming body
     *   cap before buffering, X-Webhook-Signature constant-time rotated secrets, 0..86400s replay
     *   tolerance, zero secret-presence oracles, atomic per-event dedup, atomic per-entry lock,
     *   strictly fail-closed entry/invoice/project/env/status/amount binding, and RFC 9457
     *   ProblemDetails error responses with zero exception-message leaks.
     */
    class GF_Paymos_AddOn extends GFPaymentAddOn
    {
        public const META_INVOICE_ID = 'paymos_invoice_id';
        public const META_EXTERNAL_ORDER_ID = 'paymos_external_order_id';
        public const META_PROJECT_ID = 'paymos_project_id';
        public const META_AMOUNT = 'paymos_amount';
        public const META_CURRENCY = 'paymos_currency';
        public const META_IS_TEST = 'paymos_is_test';
        public const INVOICE_MAP_OPTION_PREFIX = 'gf_paymos_inv_';
        public const ENTRY_LOCK_OPTION_PREFIX = 'gf_paymos_lock_';
        public const ENTRY_LOCK_TTL_SECONDS = 30;
        public const REST_NAMESPACE = 'paymos-gf/v1';
        public const REST_WEBHOOK_ROUTE = '/webhook';

        /** @var list<string> */
        public const WRITE_ONLY_SECRET_FIELDS = [
            'api_secret',
            'webhook_secret',
            'previous_webhook_secret',
        ];

        /** @var array<string, string> */
        private const EVENT_TO_EXPECTED_STATUS = [
            'invoice.awaiting_payment'  => 'awaiting_payment',
            'invoice.confirming'        => 'confirming',
            'invoice.underpaid_waiting' => 'underpaid_waiting',
            'invoice.paid'              => 'paid',
            'invoice.paid_over'         => 'paid_over',
            'invoice.underpaid'         => 'underpaid',
            'invoice.expired'           => 'expired',
            'invoice.cancelled'         => 'cancelled',
        ];

        protected $_version = Paymos_GF_Catalog::PLUGIN_VERSION;
        protected $_min_gravityforms_version = '2.7';
        protected $_slug = Paymos_GF_Catalog::PLUGIN_SLUG;
        protected $_path = 'gravityforms-paymos/gravityforms-paymos.php';
        protected $_full_path = '';
        protected $_title = 'Paymos Payments for Gravity Forms';
        protected $_short_title = 'Paymos';
        protected $_supports_callbacks = true;
        protected $_requires_credit_card = false;

        /** @var list<string> */
        protected $_capabilities = [
            'gravityforms_paymos',
            'gravityforms_paymos_uninstall',
        ];
        protected $_capabilities_settings_page = 'gravityforms_paymos';
        protected $_capabilities_form_settings = 'gravityforms_paymos';
        protected $_capabilities_uninstall = 'gravityforms_paymos_uninstall';

        private static ?self $_instance = null;

        private ?Paymos_GF_Client $clientOverride = null;
        private ?Paymos_GF_Event_Dedup_Store $dedupStore = null;

        /** @var callable(): int */
        private $clock;

        /** @var callable(array{status:int, headers:array<string, string>, body:string}): void|null */
        private $httpEmitter = null;

        /** @var callable(): string|null */
        private $rawBodyReader = null;

        /** @var array<string, mixed>|null */
        private ?array $lastWebhookResult = null;

        public function __construct()
        {
            $this->_full_path = defined('GRAVITYFORMS_PAYMOS_FILE')
                ? (string) GRAVITYFORMS_PAYMOS_FILE
                : dirname(__DIR__) . '/gravityforms-paymos.php';
            $this->clock = static fn(): int => time();
            parent::__construct();
        }

        public static function get_instance(): self
        {
            if (self::$_instance === null) {
                self::$_instance = new self();
            }

            return self::$_instance;
        }

        /**
         * Reset singleton instance (used by automated tests).
         */
        public static function reset_instance(): void
        {
            self::$_instance = null;
        }

        public function set_client_override(?Paymos_GF_Client $client): void
        {
            $this->clientOverride = $client;
        }

        public function set_dedup_store(Paymos_GF_Event_Dedup_Store $store): void
        {
            $this->dedupStore = $store;
        }

        /**
         * @param callable(): int $clock
         */
        public function set_clock(callable $clock): void
        {
            $this->clock = $clock;
        }

        /**
         * @param callable(array{status:int, headers:array<string, string>, body:string}): void|null $emitter
         */
        public function set_http_emitter(?callable $emitter): void
        {
            $this->httpEmitter = $emitter;
        }

        /**
         * Optional bounded stream reader override for deterministic tests of REST/callback body reading.
         *
         * @param callable(): string|null $reader
         */
        public function set_raw_body_reader(?callable $reader): void
        {
            $this->rawBodyReader = $reader;
        }

        /**
         * @return array<string, mixed>|null
         */
        public function get_last_webhook_result(): ?array
        {
            return $this->lastWebhookResult;
        }

        public function init(): void
        {
            parent::init();
            if (function_exists('add_action')) {
                add_action('rest_api_init', [$this, 'register_rest_routes']);
            }
        }

        /**
         * Register WordPress REST API webhook endpoint strictly for POST /wp-json/paymos-gf/v1/webhook.
         */
        public function register_rest_routes(): void
        {
            if (!function_exists('register_rest_route')) {
                return;
            }
            register_rest_route(
                self::REST_NAMESPACE,
                self::REST_WEBHOOK_ROUTE,
                [
                    'methods'             => 'POST',
                    // Public signed webhook endpoint; cryptographic X-Webhook-Signature verification runs fail-closed.
                    'permission_callback' => '__return_true',
                    'callback'            => [$this, 'handle_rest_webhook'],
                ]
            );
        }

        // ---------------------------------------------------------------------
        // Plugin settings (write-only secrets never echoed back in clear HTML)
        // ---------------------------------------------------------------------

        /**
         * Define Gravity Forms plugin settings fields.
         *
         * @return list<array<string, mixed>>
         */
        public function plugin_settings_fields(): array
        {
            $stored = $this->get_raw_plugin_settings();
            $callbackUrl = $this->get_callback_url();
            $restUrl = $this->get_rest_webhook_url();

            $secretPlaceholder = static function (string $key) use ($stored): string {
                return !empty($stored[$key])
                    ? 'Configured (leave blank to keep current)'
                    : 'Not configured';
            };

            return [
                [
                    'title'       => 'Paymos Merchant API Credentials',
                    'description' => 'Connect to https://api.paymos.io using your Paymos Payment API key (pk_live_* for Production or pk_test_* for Sandbox). Secrets are write-only and are never rendered back into this page.',
                    'fields'      => [
                        [
                            'name'                => 'api_key',
                            'label'               => 'Payment API Key',
                            'type'                => 'text',
                            'required'            => true,
                            'class'               => 'medium',
                            'tooltip'             => 'Paymos Payment API key starting with pk_live_ or pk_test_. Widget keys (wgt_*) and payout keys (rk_*) are rejected.',
                            'validation_callback' => [$this, 'validate_api_key_setting'],
                        ],
                        [
                            'name'                => 'api_secret',
                            'label'               => 'API Signing Secret',
                            'type'                => 'text',
                            'input_type'          => 'password',
                            'autocomplete'        => 'new-password',
                            'default_value'       => '',
                            'value'               => '',
                            'class'               => 'medium',
                            'placeholder'         => $secretPlaceholder('api_secret'),
                            'description'         => !empty($stored['api_secret'])
                                ? 'An API signing secret is stored. Leave blank to keep it unchanged.'
                                : 'Enter your sk_live_* or sk_test_* signing secret matching the API key environment.',
                            'validation_callback' => [$this, 'validate_api_secret_setting'],
                        ],
                        [
                            'name'                => 'project_id',
                            'label'               => 'Project ID',
                            'type'                => 'text',
                            'required'            => true,
                            'class'               => 'medium',
                            'tooltip'             => 'Paymos project identifier starting with prj_.',
                            'validation_callback' => [$this, 'validate_project_id_setting'],
                        ],
                    ],
                ],
                [
                    'title'       => 'Webhook Verification',
                    'description' => 'Configure one of these webhook endpoints in app.paymos.io: '
                        . self::escHtml($callbackUrl) . ' or ' . self::escHtml($restUrl),
                    'fields'      => [
                        [
                            'name'                => 'webhook_secret',
                            'label'               => 'Webhook Secret',
                            'type'                => 'text',
                            'input_type'          => 'password',
                            'autocomplete'        => 'new-password',
                            'default_value'       => '',
                            'value'               => '',
                            'class'               => 'medium',
                            'placeholder'         => $secretPlaceholder('webhook_secret'),
                            'description'         => !empty($stored['webhook_secret'])
                                ? 'A primary webhook secret (whsec_*) is stored. Leave blank to keep it unchanged.'
                                : 'Enter your primary whsec_* webhook signing secret.',
                            'validation_callback' => [$this, 'validate_webhook_secret_setting'],
                        ],
                        [
                            'name'                => 'previous_webhook_secret',
                            'label'               => 'Previous Webhook Secret (Optional Rotation)',
                            'type'                => 'text',
                            'input_type'          => 'password',
                            'autocomplete'        => 'new-password',
                            'default_value'       => '',
                            'value'               => '',
                            'class'               => 'medium',
                            'placeholder'         => $secretPlaceholder('previous_webhook_secret'),
                            'description'         => !empty($stored['previous_webhook_secret'])
                                ? 'A rotated previous webhook secret is stored. Leave blank to keep it, or check Clear below to remove it.'
                                : 'Optional previous whsec_* secret accepted during zero-downtime secret rotation.',
                            'validation_callback' => [$this, 'validate_previous_webhook_secret_setting'],
                        ],
                        [
                            'name'    => 'clear_previous_webhook_secret',
                            'label'   => 'Remove Previous Webhook Secret',
                            'type'    => 'checkbox',
                            'choices' => [
                                [
                                    'label' => 'Clear stored previous webhook secret on save',
                                    'name'  => 'clear_previous_webhook_secret',
                                ],
                            ],
                        ],
                        [
                            'name'                => 'webhook_tolerance_seconds',
                            'label'               => 'Webhook Replay Tolerance (Seconds)',
                            'type'                => 'text',
                            'default_value'       => (string) Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS,
                            'class'               => 'small',
                            'description'         => 'Allowed timestamp skew in seconds (0 to 86400; default 300).',
                            'validation_callback' => [$this, 'validate_tolerance_setting'],
                        ],
                    ],
                ],
            ];
        }

        /**
         * Override GFAddOn::get_plugin_settings() so Gravity Forms 2.7+ Settings API, System Reports,
         * and external callers NEVER receive raw stored secrets.
         *
         * @return array<string, mixed>
         */
        public function get_plugin_settings(): array
        {
            return self::maskSecretFields($this->get_raw_plugin_settings());
        }

        /**
         * Return plugin settings redacted for HTML rendering so raw secrets NEVER appear in form markup.
         *
         * @return array<string, mixed>
         */
        public function get_settings_for_render(): array
        {
            $settings = self::maskSecretFields($this->get_raw_plugin_settings());
            $settings['clear_previous_webhook_secret'] = '';

            return $settings;
        }

        /**
         * Override Gravity Forms get_current_settings() so password inputs never echo raw stored secrets.
         *
         * @return array<string, mixed>|false
         */
        public function get_current_settings()
        {
            $settings = parent::get_current_settings();
            if (!is_array($settings)) {
                return $settings;
            }

            return self::maskSecretFields($settings);
        }

        /**
         * Merge submitted settings with stored write-only secrets and validate all invariants.
         *
         * @param array<string, mixed> $submitted
         * @param array<string, mixed> $existing
         * @return array{valid:bool, settings:array<string, mixed>, errors:array<string, string>}
         */
        public function prepare_and_validate_plugin_settings(array $submitted, array $existing = []): array
        {
            $errors = [];
            $merged = $existing;

            $apiKey = isset($submitted['api_key']) && is_string($submitted['api_key'])
                ? trim($submitted['api_key'])
                : '';
            $apiSecretInput = isset($submitted['api_secret']) && is_string($submitted['api_secret'])
                ? trim($submitted['api_secret'])
                : '';
            $apiSecret = $apiSecretInput !== ''
                ? $apiSecretInput
                : (isset($existing['api_secret']) && is_string($existing['api_secret']) ? trim($existing['api_secret']) : '');

            $projectId = isset($submitted['project_id']) && is_string($submitted['project_id'])
                ? trim($submitted['project_id'])
                : '';

            $webhookSecretInput = isset($submitted['webhook_secret']) && is_string($submitted['webhook_secret'])
                ? trim($submitted['webhook_secret'])
                : '';
            $webhookSecret = $webhookSecretInput !== ''
                ? $webhookSecretInput
                : (isset($existing['webhook_secret']) && is_string($existing['webhook_secret']) ? trim($existing['webhook_secret']) : '');

            $clearPrevious = !empty($submitted['clear_previous_webhook_secret']);
            $prevWebhookInput = isset($submitted['previous_webhook_secret']) && is_string($submitted['previous_webhook_secret'])
                ? trim($submitted['previous_webhook_secret'])
                : '';
            if ($clearPrevious) {
                $previousWebhookSecret = '';
            } elseif ($prevWebhookInput !== '') {
                $previousWebhookSecret = $prevWebhookInput;
            } else {
                $previousWebhookSecret = isset($existing['previous_webhook_secret']) && is_string($existing['previous_webhook_secret'])
                    ? trim($existing['previous_webhook_secret'])
                    : '';
            }

            $rawTolerance = $submitted['webhook_tolerance_seconds'] ?? Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS;
            $tolerance = Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS;
            if (is_bool($rawTolerance) || (!is_scalar($rawTolerance) && $rawTolerance !== null)) {
                $errors['webhook_tolerance_seconds'] = 'Webhook replay tolerance must be an integer between 0 and 86400.';
            } elseif ($rawTolerance !== null) {
                $trimmedTol = is_int($rawTolerance) ? (string) $rawTolerance : trim((string) $rawTolerance);
                if ($trimmedTol === '') {
                    $tolerance = Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS;
                } elseif (preg_match('/\A(?:0|[1-9][0-9]{0,4})\z/', $trimmedTol) !== 1) {
                    $errors['webhook_tolerance_seconds'] = 'Webhook replay tolerance must be an integer between 0 and 86400.';
                } else {
                    $parsedTol = (int) $trimmedTol;
                    if ($parsedTol < Paymos_GF_Webhook::MIN_TOLERANCE_SECONDS || $parsedTol > Paymos_GF_Webhook::MAX_TOLERANCE_SECONDS) {
                        $errors['webhook_tolerance_seconds'] = 'Webhook replay tolerance must be between 0 and 86400 seconds.';
                    } else {
                        $tolerance = $parsedTol;
                    }
                }
            }

            $keyMeta = null;
            if ($apiKey !== '') {
                try {
                    $keyMeta = Paymos_GF_Redactor::classifyApiKey($apiKey);
                    if ($keyMeta['role'] !== 'payment') {
                        $errors['api_key'] = 'Gravity Forms requires a Payment API key (pk_live_* or pk_test_*), not a payout key.';
                    }
                } catch (InvalidArgumentException) {
                    $errors['api_key'] = 'API key must start with pk_live_ or pk_test_ (widget keys wgt_* are rejected).';
                }
            } else {
                $errors['api_key'] = 'A Paymos Payment API key (pk_live_* or pk_test_*) is required.';
            }

            if ($apiSecret !== '') {
                try {
                    $secretEnv = Paymos_GF_Redactor::validateApiSecret($apiSecret);
                    if ($keyMeta !== null && $keyMeta['environment'] !== $secretEnv) {
                        $errors['api_secret'] = 'API secret environment (sk_live_* / sk_test_*) must match the API key environment.';
                    }
                } catch (InvalidArgumentException) {
                    $errors['api_secret'] = 'API secret must start with sk_live_ or sk_test_ without whitespace or controls.';
                }
            } else {
                $errors['api_secret'] = 'A Paymos API signing secret (sk_live_* or sk_test_*) is required.';
            }

            if ($projectId !== '') {
                try {
                    Paymos_GF_Validation::validateProjectId($projectId);
                } catch (InvalidArgumentException) {
                    $errors['project_id'] = 'Project ID must start with prj_ followed by letters, digits, underscores, or hyphens.';
                }
            } else {
                $errors['project_id'] = 'A Paymos project_id (prj_*) is required.';
            }

            if ($webhookSecret !== '') {
                try {
                    Paymos_GF_Redactor::validateWebhookSecret($webhookSecret);
                } catch (InvalidArgumentException) {
                    $errors['webhook_secret'] = 'Webhook secret must start with whsec_ without whitespace or controls.';
                }
            }

            if ($previousWebhookSecret !== '') {
                try {
                    Paymos_GF_Redactor::validateWebhookSecret($previousWebhookSecret);
                } catch (InvalidArgumentException) {
                    $errors['previous_webhook_secret'] = 'Previous webhook secret must start with whsec_ without whitespace or controls.';
                }
            }

            $merged['api_key'] = $apiKey;
            $merged['api_secret'] = $apiSecret;
            $merged['project_id'] = $projectId;
            $merged['webhook_secret'] = $webhookSecret;
            $merged['previous_webhook_secret'] = $previousWebhookSecret;
            $merged['webhook_tolerance_seconds'] = $tolerance;
            unset($merged['clear_previous_webhook_secret']);

            return [
                'valid'    => $errors === [],
                'settings' => $merged,
                'errors'   => $errors,
            ];
        }

        /**
         * Override GFAddOn::update_plugin_settings() so blank write-only password fields preserve stored secrets.
         *
         * @param array<string, mixed> $settings
         */
        public function update_plugin_settings($settings): void
        {
            if (!is_array($settings)) {
                return;
            }
            $existing = $this->get_raw_plugin_settings();
            $prepared = $this->prepare_and_validate_plugin_settings($settings, $existing);
            if ($prepared['valid']) {
                parent::update_plugin_settings($prepared['settings']);
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_api_key_setting($field, mixed $value): void
        {
            $trimmed = is_scalar($value) ? trim((string) $value) : '';
            try {
                $meta = Paymos_GF_Redactor::classifyApiKey($trimmed);
                if ($meta['role'] !== 'payment') {
                    $this->set_field_error($field, 'Payment API key must start with pk_live_ or pk_test_.');

                    return;
                }
            } catch (InvalidArgumentException) {
                $this->set_field_error($field, 'Payment API key must start with pk_live_ or pk_test_.');

                return;
            }

            // Cross-check environment parity against posted or stored api_secret so switching
            // pk_test_* -> pk_live_* without updating api_secret surfaces a field error immediately.
            $effectiveSecret = $this->resolve_effective_setting_value('api_secret');
            if ($effectiveSecret !== '') {
                try {
                    $secretEnv = Paymos_GF_Redactor::validateApiSecret($effectiveSecret);
                    if ($meta['environment'] !== $secretEnv) {
                        $this->set_field_error(
                            $field,
                            'API key environment must match the configured API signing secret (live with sk_live_*, test with sk_test_*).'
                        );
                    }
                } catch (InvalidArgumentException) {
                    // Secret format error is reported on the api_secret field.
                }
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_api_secret_setting($field, mixed $value): void
        {
            $submitted = is_scalar($value) ? trim((string) $value) : '';
            $existing = $this->get_raw_plugin_settings();
            $effective = $submitted !== ''
                ? $submitted
                : (isset($existing['api_secret']) && is_string($existing['api_secret']) ? trim($existing['api_secret']) : '');

            if ($effective === '') {
                $this->set_field_error($field, 'API signing secret (sk_live_* or sk_test_*) is required.');

                return;
            }
            try {
                $secretEnv = Paymos_GF_Redactor::validateApiSecret($effective);
            } catch (InvalidArgumentException) {
                $this->set_field_error($field, 'API signing secret must start with sk_live_ or sk_test_.');

                return;
            }

            $effectiveKey = $this->resolve_effective_setting_value('api_key');
            if ($effectiveKey !== '') {
                try {
                    $keyMeta = Paymos_GF_Redactor::classifyApiKey($effectiveKey);
                    if ($keyMeta['environment'] !== $secretEnv) {
                        $this->set_field_error(
                            $field,
                            'API signing secret environment must match the Payment API key (sk_live_* with pk_live_*, sk_test_* with pk_test_*).'
                        );
                    }
                } catch (InvalidArgumentException) {
                    // Key format error is reported on api_key.
                }
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_project_id_setting($field, mixed $value): void
        {
            $trimmed = is_scalar($value) ? trim((string) $value) : '';
            try {
                Paymos_GF_Validation::validateProjectId($trimmed);
            } catch (InvalidArgumentException) {
                $this->set_field_error($field, 'Project ID must start with prj_.');
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_webhook_secret_setting($field, mixed $value): void
        {
            if ($value === null || $value === '') {
                return;
            }
            if (!is_scalar($value)) {
                $this->set_field_error($field, 'Webhook secret must start with whsec_.');

                return;
            }
            $trimmed = trim((string) $value);
            if ($trimmed === '') {
                return;
            }
            try {
                Paymos_GF_Redactor::validateWebhookSecret($trimmed);
            } catch (InvalidArgumentException) {
                $this->set_field_error($field, 'Webhook secret must start with whsec_.');
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_previous_webhook_secret_setting($field, mixed $value): void
        {
            if ($value === null || $value === '') {
                return;
            }
            if (!is_scalar($value)) {
                $this->set_field_error($field, 'Previous webhook secret must start with whsec_.');

                return;
            }
            $trimmed = trim((string) $value);
            if ($trimmed === '') {
                return;
            }
            try {
                Paymos_GF_Redactor::validateWebhookSecret($trimmed);
            } catch (InvalidArgumentException) {
                $this->set_field_error($field, 'Previous webhook secret must start with whsec_.');
            }
        }

        /**
         * @param array<string, mixed> $field
         */
        public function validate_tolerance_setting($field, mixed $value): void
        {
            if ($value === null || $value === '') {
                return;
            }
            if (is_bool($value) || !is_scalar($value)) {
                $this->set_field_error($field, 'Webhook tolerance must be an integer between 0 and 86400.');

                return;
            }
            $trimmed = trim((string) $value);
            if ($trimmed === '') {
                return;
            }
            if (preg_match('/\A(?:0|[1-9][0-9]{0,4})\z/', $trimmed) !== 1) {
                $this->set_field_error($field, 'Webhook tolerance must be an integer between 0 and 86400.');

                return;
            }
            $parsed = (int) $trimmed;
            if ($parsed < Paymos_GF_Webhook::MIN_TOLERANCE_SECONDS || $parsed > Paymos_GF_Webhook::MAX_TOLERANCE_SECONDS) {
                $this->set_field_error($field, 'Webhook tolerance must be between 0 and 86400 seconds.');
            }
        }

        // ---------------------------------------------------------------------
        // Feed settings (one-time Hosted Checkout payments)
        // ---------------------------------------------------------------------

        /**
         * @return list<array<string, mixed>>
         */
        public function feed_settings_fields(): array
        {
            $fields = parent::feed_settings_fields();

            $networkChoices = [['label' => 'Let customer choose on Hosted Checkout', 'value' => '']];
            foreach (Paymos_GF_Catalog::DEPOSIT_NETWORKS as $net) {
                $meta = Paymos_GF_Catalog::NETWORK_METADATA[$net];
                $networkChoices[] = [
                    'label' => $meta['display_name'] . ' (' . $net . ')',
                    'value' => $net,
                ];
            }

            $fields[] = [
                'title'  => 'Paymos Invoice Options',
                'fields' => [
                    [
                        'name'        => 'customer_fee_percent',
                        'label'       => 'Customer Fee Pass-Through (%)',
                        'type'        => 'text',
                        'class'       => 'small',
                        'description' => 'Optional 0-100 integer overriding project-level processing fee pass-through.',
                    ],
                    [
                        'name'        => 'network',
                        'label'       => 'Deposit Network (Crypto-Priced Forms Only)',
                        'type'        => 'select',
                        'choices'     => $networkChoices,
                        'description' => 'Only used when the form currency is one of USDT, USDC, USD1, DAI, or XAUT.',
                    ],
                    [
                        'name'    => 'client_id_field',
                        'label'   => 'Customer Identifier Field',
                        'type'    => 'field_select',
                        'tooltip' => 'Optional form field sent as client_id (max 200 UTF-16 code units) for attribution.',
                    ],
                ],
            ];

            return $fields;
        }

        /**
         * Paymos invoices are one-time Hosted Checkout payments.
         *
         * @return array<string, mixed>
         */
        public function supported_billing_intervals(): array
        {
            return [];
        }

        // ---------------------------------------------------------------------
        // Hosted Checkout Redirect (GFPaymentAddOn::redirect_url)
        // ---------------------------------------------------------------------

        /**
         * Create a Paymos Hosted Checkout invoice via POST /v1/invoices (strict 8-field allowlist),
         * verify payment_url (and matching invoice_id) against checkout.paymos.io / pay.paymos.io,
         * persist entry-to-invoice binding in entry meta & per-invoice lookup option, and return
         * the verified Hosted Checkout URL for redirection.
         *
         * @param array<string, mixed> $feed
         * @param array<string, mixed> $submission_data
         * @param array<string, mixed> $form
         * @param array<string, mixed> $entry
         */
        public function redirect_url($feed, $submission_data, $form, $entry): string
        {
            $settings = $this->get_raw_plugin_settings();
            $secrets = $this->collectSensitiveValues($settings);

            try {
                $client = $this->get_api_client();
                if ($client === null) {
                    $this->log_redacted_error('Paymos checkout skipped: API credentials are not configured.', $secrets);

                    return '';
                }

                $entryId = isset($entry['id']) ? (int) $entry['id'] : 0;
                $formId = isset($form['id']) ? (int) $form['id'] : (int) ($entry['form_id'] ?? 0);
                if ($entryId <= 0 || $formId <= 0) {
                    $this->log_redacted_error('Paymos checkout skipped: invalid Gravity Forms entry or form ID.', $secrets);

                    return '';
                }

                $rawAmount = $submission_data['payment_amount'] ?? null;
                $entryCurrency = isset($entry['currency']) && is_string($entry['currency'])
                    ? trim($entry['currency'])
                    : '';
                if ($entryCurrency === '' && class_exists('GFCommon') && method_exists('GFCommon', 'get_currency')) {
                    $entryCurrency = trim((string) GFCommon::get_currency());
                }
                $currency = strtoupper($entryCurrency !== '' ? $entryCurrency : 'USD');

                $formattedAmount = Paymos_GF_Validation::formatAmountForCurrency($rawAmount, $currency);
                $projectId = Paymos_GF_Validation::validateProjectId(trim((string) ($settings['project_id'] ?? '')));
                $externalOrderId = 'gf-' . $formId . '-' . $entryId;

                $payload = [
                    'project_id'        => $projectId,
                    'amount'            => $formattedAmount,
                    'currency'          => $currency,
                    'external_order_id' => $externalOrderId,
                ];

                $feedMeta = isset($feed['meta']) && is_array($feed['meta']) ? $feed['meta'] : [];

                if (
                    isset($feedMeta['network'])
                    && is_string($feedMeta['network'])
                    && trim($feedMeta['network']) !== ''
                    && Paymos_GF_Catalog::isCryptoCurrency($currency)
                ) {
                    $payload['network'] = strtoupper(trim($feedMeta['network']));
                }

                if (isset($feedMeta['customer_fee_percent']) && $feedMeta['customer_fee_percent'] !== '') {
                    $feeVal = filter_var(
                        $feedMeta['customer_fee_percent'],
                        FILTER_VALIDATE_INT,
                        ['options' => ['min_range' => 0, 'max_range' => 100]]
                    );
                    if (is_int($feeVal)) {
                        $payload['customer_fee_percent'] = $feeVal;
                    }
                }

                $clientId = $this->resolve_client_id($feedMeta, $entry, $submission_data);
                if ($clientId !== null) {
                    $payload['client_id'] = $clientId;
                }

                $products = $this->map_line_items_to_products($submission_data, $currency);
                if ($products !== []) {
                    $payload['products'] = $products;
                }

                $invoice = $client->createInvoice($payload);

                $invoiceId = isset($invoice['invoice_id']) && is_string($invoice['invoice_id'])
                    ? trim($invoice['invoice_id'])
                    : '';
                $invoiceId = Paymos_GF_Validation::validatePrefixedInvoiceId($invoiceId);

                $paymentUrl = isset($invoice['payment_url']) && is_string($invoice['payment_url'])
                    ? $invoice['payment_url']
                    : '';
                $verifiedUrl = Paymos_GF_Validation::validateHostedCheckoutUrl($paymentUrl);
                $urlInvoiceId = Paymos_GF_Validation::extractCheckoutInvoiceId($verifiedUrl);
                if (!hash_equals($invoiceId, $urlInvoiceId)) {
                    $this->log_redacted_error('Paymos checkout rejected: payment_url invoice ID mismatch.', $secrets);

                    return '';
                }

                $isTest = isset($invoice['is_test']) && is_bool($invoice['is_test'])
                    ? $invoice['is_test']
                    : $client->isSandbox();

                // Persist fail-closed entry <-> invoice binding
                $this->store_entry_meta($entryId, self::META_INVOICE_ID, $invoiceId);
                $this->store_entry_meta($entryId, self::META_EXTERNAL_ORDER_ID, $externalOrderId);
                $this->store_entry_meta($entryId, self::META_PROJECT_ID, $projectId);
                $this->store_entry_meta($entryId, self::META_AMOUNT, $formattedAmount);
                $this->store_entry_meta($entryId, self::META_CURRENCY, $currency);
                $this->store_entry_meta($entryId, self::META_IS_TEST, $isTest ? '1' : '0');
                $this->record_invoice_entry_mapping($invoiceId, $entryId);

                return $verifiedUrl;
            } catch (\Throwable) {
                $this->log_redacted_error('Paymos checkout invoice creation failed.', $secrets);

                return '';
            }
        }

        // ---------------------------------------------------------------------
        // Webhook Callback (?callback=gravityforms-paymos) & REST Route
        // ---------------------------------------------------------------------

        public function is_callback_valid(): bool
        {
            return isset($_GET['callback'])
                && is_string($_GET['callback'])
                && hash_equals($this->_slug, $_GET['callback']);
        }

        /**
         * Gravity Forms ?callback=gravityforms-paymos entrypoint.
         *
         * Pre-validates method, RFC 9112 framing, Content-Encoding, and Content-Type BEFORE
         * reading php://input with a bounded 1 MiB + 1 byte stream cap.
         */
        public function callback()
        {
            $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                ? $_SERVER['REQUEST_METHOD']
                : 'GET';

            if (strtoupper(trim($method)) !== 'POST') {
                $result = $this->process_webhook_http_request($method, '', [], ($this->clock)());
                $this->emit_http_response($result);

                return false;
            }

            $headers = Paymos_GF_Webhook::collectRequestHeaders();

            $precheck = $this->precheck_webhook_headers($headers);
            if ($precheck !== null) {
                $response = $this->finalize_webhook_result($precheck->toHttpResponse());
                $this->emit_http_response($response);

                return false;
            }

            $rawBody = $this->read_bounded_raw_body();
            $result = $this->process_webhook_http_request($method, $rawBody, $headers, ($this->clock)());
            $this->emit_http_response($result);

            return false;
        }

        /**
         * WordPress REST API entrypoint for POST /wp-json/paymos-gf/v1/webhook.
         *
         * Filters synthetic empty CGI headers, validates framing & Content-Encoding BEFORE
         * streaming php://input bounded to 1 MiB + 1 byte, and falls back to $request->get_body()
         * only when php://input is empty (e.g. unit tests).
         *
         * @param object                    $request WP_REST_Request instance.
         * @param array<string, mixed>|null $server  Optional $_SERVER override for deterministic tests.
         * @param string|null               $sapi    Optional PHP_SAPI override for deterministic tests.
         * @return object|array<string, mixed> WP_REST_Response when available, or response descriptor.
         */
        public function handle_rest_webhook(object $request, ?array $server = null, ?string $sapi = null)
        {
            $method = method_exists($request, 'get_method') ? (string) $request->get_method() : 'POST';
            $serverMap = $server ?? $_SERVER;
            $effectiveSapi = $sapi ?? \PHP_SAPI;
            $isCgiSapi = in_array($effectiveSapi, ['fpm-fcgi', 'cgi-fcgi', 'cgi', 'litespeed'], true);
            $syntheticEmptyNames = [
                'content-length'      => ['CONTENT_LENGTH', 'HTTP_CONTENT_LENGTH'],
                'content-type'        => ['CONTENT_TYPE', 'HTTP_CONTENT_TYPE'],
                'x-webhook-signature' => ['HTTP_X_WEBHOOK_SIGNATURE'],
            ];

            $headers = [];
            if (method_exists($request, 'get_headers')) {
                $rawHeaders = $request->get_headers();
                if (is_array($rawHeaders)) {
                    foreach ($rawHeaders as $name => $val) {
                        if (!is_string($name)) {
                            continue;
                        }
                        $headerName = str_replace('_', '-', strtolower($name));
                        $values = is_array($val) ? array_values(array_map('strval', $val)) : (is_string($val) ? [$val] : []);

                        if (isset($syntheticEmptyNames[$headerName]) && $values === ['']) {
                            $hasSyntheticServerEmpty = false;
                            foreach ($syntheticEmptyNames[$headerName] as $serverKey) {
                                if (array_key_exists($serverKey, $serverMap) && $serverMap[$serverKey] === '') {
                                    $hasSyntheticServerEmpty = true;
                                    break;
                                }
                            }
                            if ($isCgiSapi || $hasSyntheticServerEmpty) {
                                continue;
                            }
                        }

                        if (count($values) === 1) {
                            $headers[$headerName] = $values[0];
                        } elseif ($values !== []) {
                            $headers[$headerName] = $values;
                        }
                    }
                }
            }

            if (strtoupper(trim($method)) !== 'POST') {
                return $this->to_rest_response(
                    $this->finalize_webhook_result(Paymos_GF_Webhook::problemForFailure(405)->toHttpResponse())
                );
            }

            $precheck = $this->precheck_webhook_headers($headers);
            if ($precheck !== null) {
                return $this->to_rest_response(
                    $this->finalize_webhook_result($precheck->toHttpResponse())
                );
            }

            // Stream php://input bounded to 1 MiB + 1 byte BEFORE touching $request->get_body()
            $rawBody = $this->read_bounded_raw_body();
            if ($rawBody === '' && method_exists($request, 'get_body')) {
                $bodyFromReq = $request->get_body();
                if (is_string($bodyFromReq)) {
                    $rawBody = $bodyFromReq;
                }
            }

            $result = $this->process_webhook_http_request($method, $rawBody, $headers, ($this->clock)());

            return $this->to_rest_response($result);
        }

        /**
         * Deterministic, fail-closed webhook processor shared by both ?callback=gravityforms-paymos
         * and POST /wp-json/paymos-gf/v1/webhook.
         *
         * @param array<int|string, mixed> $headers
         * @return array{status:int, headers:array<string, string>, body:string, action?:?array<string, mixed>}
         */
        public function process_webhook_http_request(
            string $method,
            string $rawBody,
            array $headers,
            ?int $now = null
        ): array {
            if (strtoupper(trim($method)) !== 'POST') {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(405)->toHttpResponse()
                );
            }

            $framingProblem = Paymos_GF_Webhook::validateRequestFraming($headers);
            if ($framingProblem !== null) {
                return $this->finalize_webhook_result($framingProblem->toHttpResponse());
            }

            $encodingProblem = Paymos_GF_Webhook::validateContentEncoding($headers);
            if ($encodingProblem !== null) {
                return $this->finalize_webhook_result($encodingProblem->toHttpResponse());
            }

            if (strlen($rawBody) > Paymos_GF_Webhook::MAX_BODY_BYTES) {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(413)->toHttpResponse()
                );
            }

            if (!Paymos_GF_Webhook::hasValidJsonContentType($headers)) {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(415)->toHttpResponse()
                );
            }

            $settings = $this->get_raw_plugin_settings();
            $primarySecret = isset($settings['webhook_secret']) && is_string($settings['webhook_secret'])
                ? trim($settings['webhook_secret'])
                : '';
            $previousSecret = isset($settings['previous_webhook_secret']) && is_string($settings['previous_webhook_secret'])
                ? trim($settings['previous_webhook_secret'])
                : '';

            $tolerance = self::parseStoredTolerance($settings['webhook_tolerance_seconds'] ?? null);
            if ($tolerance === null) {
                // Corrupted tolerance fails closed with uniform non-oracle 401
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(401)->toHttpResponse()
                );
            }

            $effectiveNow = $now ?? ($this->clock)();

            // Single uniform 401 on EVERY missing/duplicate/aliased header, unconfigured secret,
            // replay window, or HMAC mismatch (ZERO secret-presence oracle).
            $verification = Paymos_GF_Webhook::verifyHeaders(
                $rawBody,
                $headers,
                $primarySecret !== '' ? $primarySecret : null,
                $previousSecret !== '' ? $previousSecret : null,
                $tolerance,
                $effectiveNow,
                Paymos_GF_Webhook::MAX_BODY_BYTES
            );

            if (!$verification['valid']) {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(401)->toHttpResponse()
                );
            }

            try {
                $event = Paymos_GF_Webhook::decodeAndValidateEnvelope($rawBody, [1, 2]);
            } catch (\Throwable) {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(400)->toHttpResponse()
                );
            }

            $eventId = (string) $event['event_id'];
            $eventType = (string) $event['event_type'];
            $data = is_array($event['data']) ? $event['data'] : [];

            $dedup = $this->get_dedup_store();
            try {
                $acquired = $dedup->acquire($eventId, $effectiveNow);
            } catch (\Throwable) {
                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(500)->toHttpResponse()
                );
            }

            if (!$acquired) {
                return $this->finalize_webhook_result(self::json_ok_response([
                    'received'   => true,
                    'duplicate'  => true,
                    'event_id'   => $eventId,
                    'event_type' => $eventType,
                ]));
            }

            try {
                if (str_starts_with($eventType, 'invoice.')) {
                    $binding = $this->resolve_and_verify_entry_binding($data, $eventType, $settings);
                    if (!$binding['ok']) {
                        $dedup->release($eventId);

                        return $this->finalize_webhook_result(
                            Paymos_GF_Webhook::problemForFailure($binding['status'])->toHttpResponse()
                        );
                    }

                    $entryId = (int) $binding['entry']['id'];
                    $invoiceId = (string) $binding['invoice_id'];

                    $lockToken = $this->acquire_entry_lock($entryId, $effectiveNow);
                    if ($lockToken === null) {
                        $dedup->release($eventId);

                        return $this->finalize_webhook_result(
                            Paymos_GF_Webhook::problemForFailure(503)->toHttpResponse()
                        );
                    }

                    try {
                        // Reload fresh entry under per-entry lock so concurrent transitions see latest status
                        $freshEntry = $this->load_entry($entryId);
                        if ($freshEntry === null) {
                            $dedup->release($eventId);

                            return $this->finalize_webhook_result(
                                Paymos_GF_Webhook::problemForFailure(409)->toHttpResponse()
                            );
                        }

                        $action = $this->apply_invoice_event_to_entry($freshEntry, $eventType, $invoiceId, $data);
                        $updatedEntry = $this->load_entry($entryId) ?? $freshEntry;

                        if (function_exists('do_action')) {
                            do_action('gravityforms_paymos_webhook_event', $event, $updatedEntry);
                        }

                        $response = self::json_ok_response([
                            'received'   => true,
                            'duplicate'  => false,
                            'event_id'   => $eventId,
                            'event_type' => $eventType,
                            'entry_id'   => $entryId,
                            'invoice_id' => $invoiceId,
                        ]);
                        $response['action'] = $action;

                        return $this->finalize_webhook_result($response);
                    } finally {
                        $this->release_entry_lock($entryId, $lockToken);
                    }
                }

                // Non-invoice Paymos events (withdrawal.*, payment_channel.*) are verified,
                // deduplicated, and surfaced to WordPress hooks cleanly.
                if (function_exists('do_action')) {
                    do_action('gravityforms_paymos_webhook_event', $event, null);
                }

                return $this->finalize_webhook_result(self::json_ok_response([
                    'received'   => true,
                    'duplicate'  => false,
                    'event_id'   => $eventId,
                    'event_type' => $eventType,
                ]));
            } catch (\Throwable) {
                try {
                    $dedup->release($eventId);
                } catch (\Throwable) {
                    // Fail safely without leaking exception details.
                }

                return $this->finalize_webhook_result(
                    Paymos_GF_Webhook::problemForFailure(500)->toHttpResponse()
                );
            }
        }

        // ---------------------------------------------------------------------
        // Strictly fail-closed entry-invoice binding & GF payment transitions
        // ---------------------------------------------------------------------

        /**
         * Strictly fail-closed verification of Gravity Forms entry <-> Paymos invoice binding:
         * - Valid inv_* invoice_id
         * - data.status present & matches $eventType
         * - data.is_test strict bool matching BOTH stored entry meta AND active api_key environment
         * - data.project_id non-empty string matching BOTH stored entry meta AND active configured project_id
         * - Valid canonical gf-{formId}-{entryId} external_order_id + required entry form_id match
         * - Exact stored paymos_invoice_id match
         * - On invoice.paid / invoice.paid_over: required stored amount/currency AND required strict string
         *   data.order.amount & data.order.currency matching stored values
         *
         * @param array<string, mixed> $data
         * @param array<string, mixed> $settings
         * @return array{ok:bool, status:int, entry?:array<string, mixed>, invoice_id?:string}
         */
        private function resolve_and_verify_entry_binding(array $data, string $eventType, array $settings): array
        {
            $rawInvoiceId = isset($data['invoice_id']) && is_string($data['invoice_id'])
                ? trim($data['invoice_id'])
                : '';
            try {
                $invoiceId = Paymos_GF_Validation::validatePrefixedInvoiceId($rawInvoiceId);
            } catch (InvalidArgumentException) {
                return ['ok' => false, 'status' => 400];
            }

            // 1. Require data.status matching $eventType
            if (!isset($data['status']) || !is_string($data['status'])) {
                return ['ok' => false, 'status' => 409];
            }
            $wireStatus = trim($data['status']);
            if ($eventType === 'invoice.paid_late') {
                if (!in_array($wireStatus, Paymos_GF_Catalog::TERMINAL_INVOICE_STATUSES, true)) {
                    return ['ok' => false, 'status' => 409];
                }
            } elseif (isset(self::EVENT_TO_EXPECTED_STATUS[$eventType])) {
                if (!hash_equals(self::EVENT_TO_EXPECTED_STATUS[$eventType], $wireStatus)) {
                    return ['ok' => false, 'status' => 409];
                }
            } else {
                return ['ok' => false, 'status' => 409];
            }

            // 2. Require strict bool data.is_test matching active api_key environment
            if (!array_key_exists('is_test', $data) || !is_bool($data['is_test'])) {
                return ['ok' => false, 'status' => 409];
            }
            $configuredApiKey = isset($settings['api_key']) && is_string($settings['api_key'])
                ? trim($settings['api_key'])
                : '';
            try {
                $activeKeyMeta = Paymos_GF_Redactor::classifyApiKey($configuredApiKey);
            } catch (InvalidArgumentException) {
                return ['ok' => false, 'status' => 409];
            }
            $activeIsTest = ($activeKeyMeta['environment'] === 'sandbox');
            if ($data['is_test'] !== $activeIsTest) {
                return ['ok' => false, 'status' => 409];
            }

            // 3. Require non-empty string data.project_id matching active configured project_id
            if (!isset($data['project_id']) || !is_string($data['project_id'])) {
                return ['ok' => false, 'status' => 409];
            }
            $wireProjectId = trim($data['project_id']);
            $configuredProjectId = isset($settings['project_id']) && is_string($settings['project_id'])
                ? trim($settings['project_id'])
                : '';
            if ($wireProjectId === '' || $configuredProjectId === '' || !hash_equals($configuredProjectId, $wireProjectId)) {
                return ['ok' => false, 'status' => 409];
            }

            // 4. Parse optional external_order_id strictly (reject non-canonical / overflowing gf-* IDs)
            $externalOrderId = null;
            if (isset($data['order']) && is_array($data['order']) && array_key_exists('external_id', $data['order']) && $data['order']['external_id'] !== null) {
                if (!is_string($data['order']['external_id'])) {
                    return ['ok' => false, 'status' => 409];
                }
                $externalOrderId = trim($data['order']['external_id']);
            } elseif (array_key_exists('external_order_id', $data) && $data['external_order_id'] !== null) {
                if (!is_string($data['external_order_id'])) {
                    return ['ok' => false, 'status' => 409];
                }
                $externalOrderId = trim($data['external_order_id']);
            }

            $entryIdFromOrder = null;
            $formIdFromOrder = null;
            if ($externalOrderId !== null) {
                if (preg_match('/\Agf-([1-9][0-9]{0,17})-([1-9][0-9]{0,17})\z/', $externalOrderId, $m) === 1) {
                    $parsedForm = filter_var($m[1], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                    $parsedEntry = filter_var($m[2], FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                    if (!is_int($parsedForm) || !is_int($parsedEntry)) {
                        return ['ok' => false, 'status' => 409];
                    }
                    $formIdFromOrder = $parsedForm;
                    $entryIdFromOrder = $parsedEntry;
                } elseif (str_starts_with($externalOrderId, 'gf-')) {
                    return ['ok' => false, 'status' => 409];
                }
            }

            $entryIdFromMap = $this->lookup_entry_id_by_invoice($invoiceId);
            if ($entryIdFromOrder !== null && $entryIdFromMap !== null && $entryIdFromOrder !== $entryIdFromMap) {
                return ['ok' => false, 'status' => 409];
            }

            $targetEntryId = $entryIdFromOrder ?? $entryIdFromMap;
            if ($targetEntryId === null || $targetEntryId <= 0) {
                return ['ok' => false, 'status' => 409];
            }

            $entry = $this->load_entry($targetEntryId);
            if ($entry === null) {
                return ['ok' => false, 'status' => 409];
            }

            // Require entry.form_id to be present & match whenever external_order_id specifies a form ID
            if ($formIdFromOrder !== null) {
                $entryFormId = filter_var($entry['form_id'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($entryFormId) || $entryFormId !== $formIdFromOrder) {
                    return ['ok' => false, 'status' => 409];
                }
            }

            // 5. Stored entry meta MUST exist and match invoice_id, project_id, is_test, and external_order_id
            $storedInvoiceId = $this->get_entry_meta_string($targetEntryId, self::META_INVOICE_ID);
            if ($storedInvoiceId === '' || !hash_equals($storedInvoiceId, $invoiceId)) {
                return ['ok' => false, 'status' => 409];
            }

            $storedProjectId = $this->get_entry_meta_string($targetEntryId, self::META_PROJECT_ID);
            if ($storedProjectId === '' || !hash_equals($storedProjectId, $wireProjectId)) {
                return ['ok' => false, 'status' => 409];
            }

            $storedIsTest = $this->get_entry_meta_string($targetEntryId, self::META_IS_TEST);
            if (($storedIsTest !== '0' && $storedIsTest !== '1') || (($storedIsTest === '1') !== $data['is_test'])) {
                return ['ok' => false, 'status' => 409];
            }

            $storedExternalOrderId = $this->get_entry_meta_string($targetEntryId, self::META_EXTERNAL_ORDER_ID);
            if ($externalOrderId !== null && $storedExternalOrderId !== '' && !hash_equals($storedExternalOrderId, $externalOrderId)) {
                return ['ok' => false, 'status' => 409];
            }

            // 6. On invoice.paid / invoice.paid_over, REQUIRE stored amount/currency AND strict string order.amount/currency match
            if ($eventType === 'invoice.paid' || $eventType === 'invoice.paid_over') {
                $storedCurrency = $this->get_entry_meta_string($targetEntryId, self::META_CURRENCY);
                $storedAmount = $this->get_entry_meta_string($targetEntryId, self::META_AMOUNT);
                if ($storedCurrency === '' || $storedAmount === '') {
                    return ['ok' => false, 'status' => 409];
                }
                if (
                    !isset($data['order'])
                    || !is_array($data['order'])
                    || !isset($data['order']['amount'], $data['order']['currency'])
                    || !is_string($data['order']['amount'])
                    || !is_string($data['order']['currency'])
                ) {
                    return ['ok' => false, 'status' => 409];
                }
                $wireCurrency = strtoupper(trim($data['order']['currency']));
                $wireAmount = trim($data['order']['amount']);
                if (
                    $wireCurrency === ''
                    || !hash_equals(strtoupper($storedCurrency), $wireCurrency)
                    || !Paymos_GF_Validation::decimalStringsEqual($wireAmount, $storedAmount)
                ) {
                    return ['ok' => false, 'status' => 409];
                }
            }

            return [
                'ok'         => true,
                'status'     => 200,
                'entry'      => $entry,
                'invoice_id' => $invoiceId,
            ];
        }

        /**
         * Apply verified Paymos invoice lifecycle event to a Gravity Forms entry.
         *
         * @param array<string, mixed> $entry
         * @param array<string, mixed> $data
         * @return array<string, mixed>|null
         */
        private function apply_invoice_event_to_entry(
            array $entry,
            string $eventType,
            string $invoiceId,
            array $data
        ): ?array {
            $entryId = (int) $entry['id'];
            $currentStatus = strtolower(trim((string) ($entry['payment_status'] ?? '')));
            $storedAmount = $this->get_entry_meta_string($entryId, self::META_AMOUNT);
            $amountFloat = $storedAmount !== '' ? (float) $storedAmount : (float) ($entry['payment_amount'] ?? 0);

            if ($eventType === 'invoice.paid' || $eventType === 'invoice.paid_over') {
                if ($currentStatus === 'paid') {
                    return [
                        'type'           => 'complete_payment',
                        'transaction_id' => $invoiceId,
                        'amount'         => $amountFloat,
                        'already_paid'   => true,
                    ];
                }

                $note = $eventType === 'invoice.paid_over'
                    ? 'Paymos invoice settled (overpaid). Invoice ID: ' . $invoiceId
                    : 'Paymos invoice settled. Invoice ID: ' . $invoiceId;

                $action = [
                    'type'           => 'complete_payment',
                    'transaction_id' => $invoiceId,
                    'amount'         => $amountFloat,
                    'entry_id'       => $entryId,
                    'payment_status' => 'Paid',
                    'payment_method' => 'Paymos',
                    'note'           => $note,
                ];
                $this->complete_payment($entry, $action);

                return $action;
            }

            if (in_array($eventType, ['invoice.expired', 'invoice.underpaid', 'invoice.cancelled'], true)) {
                if ($currentStatus === 'paid' || $currentStatus === 'failed') {
                    return null;
                }

                $reasonLabel = match ($eventType) {
                    'invoice.expired'   => 'expired',
                    'invoice.underpaid' => 'underpaid',
                    default             => 'cancelled',
                };
                $action = [
                    'type'           => 'fail_payment',
                    'transaction_id' => $invoiceId,
                    'amount'         => $amountFloat,
                    'entry_id'       => $entryId,
                    'payment_status' => 'Failed',
                    'note'           => 'Paymos invoice ' . $reasonLabel . '. Invoice ID: ' . $invoiceId,
                ];
                $this->fail_payment($entry, $action);

                return $action;
            }

            if ($eventType === 'invoice.paid_late') {
                $this->add_note(
                    $entryId,
                    'Paymos reported a late payment after invoice closure (manual review required). Invoice ID: ' . $invoiceId
                );

                return ['type' => 'add_note', 'entry_id' => $entryId, 'event_type' => $eventType];
            }

            if (in_array($eventType, ['invoice.confirming', 'invoice.awaiting_payment', 'invoice.underpaid_waiting'], true)) {
                if ($currentStatus !== 'paid') {
                    $statusLabel = match ($eventType) {
                        'invoice.confirming'        => 'confirming on-chain',
                        'invoice.underpaid_waiting' => 'partially paid, awaiting remaining balance',
                        default                     => 'awaiting payment',
                    };
                    $this->add_note($entryId, 'Paymos invoice status: ' . $statusLabel . '. Invoice ID: ' . $invoiceId);
                }

                return ['type' => 'add_note', 'entry_id' => $entryId, 'event_type' => $eventType];
            }

            return null;
        }

        // ---------------------------------------------------------------------
        // Atomic per-entry lock & per-invoice lookup helpers
        // ---------------------------------------------------------------------

        public static function invoiceMapOptionKey(string $invoiceId): string
        {
            return self::INVOICE_MAP_OPTION_PREFIX . hash('sha256', $invoiceId);
        }

        public static function entryLockOptionKey(int $entryId): string
        {
            return self::ENTRY_LOCK_OPTION_PREFIX . $entryId;
        }

        /**
         * Atomically acquire an owner-tokened per-entry lock.
         *
         * Returns the random owner token on acquisition (or "" when WP options are unavailable),
         * or null when another active worker currently holds a non-expired lock.
         */
        public function acquire_entry_lock(int $entryId, int $now): ?string
        {
            if (!function_exists('add_option') || !function_exists('get_option') || !function_exists('delete_option')) {
                return '';
            }
            $lockKey = self::entryLockOptionKey($entryId);
            $ownerToken = bin2hex(random_bytes(16));
            $payload = [
                'token'      => $ownerToken,
                'expires_at' => $now + self::ENTRY_LOCK_TTL_SECONDS,
            ];

            if (add_option($lockKey, $payload, '', false)) {
                return $ownerToken;
            }

            $existing = get_option($lockKey, false);
            $existingExp = is_array($existing)
                ? Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt($existing['expires_at'] ?? null)
                : Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt($existing);

            if ($existingExp !== null && $existingExp < $now) {
                delete_option($lockKey);

                return add_option($lockKey, $payload, '', false) ? $ownerToken : null;
            }

            return null;
        }

        /**
         * Release a per-entry lock ONLY if the current stored lock is still owned by $ownerToken,
         * preventing a stalled worker from deleting another worker's reclaimed live lock.
         */
        public function release_entry_lock(int $entryId, string $ownerToken): void
        {
            if ($ownerToken === '' || !function_exists('get_option') || !function_exists('delete_option')) {
                return;
            }
            $lockKey = self::entryLockOptionKey($entryId);
            $current = get_option($lockKey, false);
            if (
                is_array($current)
                && isset($current['token'])
                && is_string($current['token'])
                && hash_equals($current['token'], $ownerToken)
            ) {
                delete_option($lockKey);
            }
        }

        // ---------------------------------------------------------------------
        // Client & helper utilities
        // ---------------------------------------------------------------------

        public function get_api_client(): ?Paymos_GF_Client
        {
            if ($this->clientOverride !== null) {
                return $this->clientOverride;
            }
            $settings = $this->get_raw_plugin_settings();
            $apiKey = isset($settings['api_key']) && is_string($settings['api_key']) ? trim($settings['api_key']) : '';
            $apiSecret = isset($settings['api_secret']) && is_string($settings['api_secret']) ? trim($settings['api_secret']) : '';
            $projectId = isset($settings['project_id']) && is_string($settings['project_id']) ? trim($settings['project_id']) : '';

            if ($apiKey === '' || $apiSecret === '') {
                return null;
            }

            return new Paymos_GF_Client(
                $apiKey,
                $apiSecret,
                $projectId,
                Paymos_GF_Catalog::API_BASE_URL,
                Paymos_GF_Client::DEFAULT_TIMEOUT_SECONDS,
                null,
                $this->clock
            );
        }

        public function get_callback_url(): string
        {
            $base = function_exists('home_url') ? (string) home_url('/') : 'https://example.com/';

            return rtrim($base, '/') . '/?callback=' . $this->_slug;
        }

        public function get_rest_webhook_url(): string
        {
            if (function_exists('rest_url')) {
                return (string) rest_url(self::REST_NAMESPACE . self::REST_WEBHOOK_ROUTE);
            }

            return 'https://example.com/wp-json/' . self::REST_NAMESPACE . self::REST_WEBHOOK_ROUTE;
        }

        /**
         * Read raw stored plugin settings directly from WordPress options (never exposed via public API).
         *
         * @return array<string, mixed>
         */
        private function get_raw_plugin_settings(): array
        {
            if (function_exists('get_option')) {
                $raw = get_option('gravityformsaddon_' . $this->_slug . '_settings', []);

                return is_array($raw) ? $raw : [];
            }

            $settings = parent::get_plugin_settings();

            return is_array($settings) ? $settings : [];
        }

        /**
         * @param array<string, mixed> $settings
         * @return array<string, mixed>
         */
        private static function maskSecretFields(array $settings): array
        {
            foreach (self::WRITE_ONLY_SECRET_FIELDS as $secretField) {
                if (array_key_exists($secretField, $settings)) {
                    $settings[$secretField] = '';
                }
            }

            return $settings;
        }

        private function resolve_effective_setting_value(string $fieldName): string
        {
            if (method_exists($this, 'get_posted_settings')) {
                $posted = $this->get_posted_settings();
                if (is_array($posted) && isset($posted[$fieldName]) && is_scalar($posted[$fieldName])) {
                    $postedVal = trim((string) $posted[$fieldName]);
                    if ($postedVal !== '') {
                        return $postedVal;
                    }
                }
            }
            $stored = $this->get_raw_plugin_settings();

            return isset($stored[$fieldName]) && is_string($stored[$fieldName]) ? trim($stored[$fieldName]) : '';
        }

        private static function parseStoredTolerance(mixed $raw): ?int
        {
            if ($raw === null || $raw === '') {
                return Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS;
            }
            if (is_bool($raw)) {
                return null;
            }
            if (is_int($raw)) {
                return ($raw >= Paymos_GF_Webhook::MIN_TOLERANCE_SECONDS && $raw <= Paymos_GF_Webhook::MAX_TOLERANCE_SECONDS)
                    ? $raw
                    : null;
            }
            if (is_string($raw)) {
                $trimmed = trim($raw);
                if ($trimmed === '') {
                    return Paymos_GF_Webhook::DEFAULT_TOLERANCE_SECONDS;
                }
                if (preg_match('/\A(?:0|[1-9][0-9]*)\z/', $trimmed) !== 1) {
                    return null;
                }
                $parsed = filter_var($trimmed, FILTER_VALIDATE_INT, [
                    'options' => [
                        'min_range' => Paymos_GF_Webhook::MIN_TOLERANCE_SECONDS,
                        'max_range' => Paymos_GF_Webhook::MAX_TOLERANCE_SECONDS,
                    ],
                ]);

                return is_int($parsed) ? $parsed : null;
            }

            return null;
        }

        /**
         * @param array<int|string, mixed> $headers
         */
        private function precheck_webhook_headers(array $headers): ?Paymos_GF_Problem_Details
        {
            $framingProblem = Paymos_GF_Webhook::validateRequestFraming($headers);
            if ($framingProblem !== null) {
                return $framingProblem;
            }

            $encodingProblem = Paymos_GF_Webhook::validateContentEncoding($headers);
            if ($encodingProblem !== null) {
                return $encodingProblem;
            }

            if (!Paymos_GF_Webhook::hasValidJsonContentType($headers)) {
                return Paymos_GF_Webhook::problemForFailure(415);
            }

            return null;
        }

        private function read_bounded_raw_body(): string
        {
            if ($this->rawBodyReader !== null) {
                return ($this->rawBodyReader)();
            }

            return Paymos_GF_Webhook::readPhpInputBounded(Paymos_GF_Webhook::MAX_BODY_BYTES);
        }

        /**
         * @param array{status:int, headers:array<string, string>, body:string} $result
         * @return object|array<string, mixed>
         */
        private function to_rest_response(array $result)
        {
            if (class_exists('WP_REST_Response')) {
                $decoded = json_decode($result['body'], true);
                $response = new WP_REST_Response(is_array($decoded) ? $decoded : null, $result['status']);
                foreach ($result['headers'] as $hName => $hVal) {
                    $response->header($hName, $hVal);
                }

                return $response;
            }

            return $result;
        }

        private function get_dedup_store(): Paymos_GF_Event_Dedup_Store
        {
            if ($this->dedupStore === null) {
                $this->dedupStore = new Paymos_GF_Event_Dedup_Store();
            }

            return $this->dedupStore;
        }

        /**
         * @param array<string, mixed> $feedMeta
         * @param array<string, mixed> $entry
         * @param array<string, mixed> $submissionData
         */
        private function resolve_client_id(array $feedMeta, array $entry, array $submissionData): ?string
        {
            $candidate = '';
            if (isset($feedMeta['client_id_field']) && is_string($feedMeta['client_id_field']) && $feedMeta['client_id_field'] !== '') {
                $fieldKey = $feedMeta['client_id_field'];
                if (isset($entry[$fieldKey]) && is_scalar($entry[$fieldKey])) {
                    $candidate = trim((string) $entry[$fieldKey]);
                }
            }
            if ($candidate === '' && isset($submissionData['email']) && is_string($submissionData['email'])) {
                $candidate = trim($submissionData['email']);
            }
            if (
                $candidate === ''
                || Paymos_GF_Redactor::containsControlChar($candidate)
                || Paymos_GF_Redactor::containsAnchoredSecretPrefix($candidate)
            ) {
                return null;
            }
            if (Paymos_GF_Redactor::utf16Length($candidate) > 200) {
                $candidate = Paymos_GF_Redactor::truncateUtf16($candidate, 200);
            }

            return $candidate !== '' ? $candidate : null;
        }

        /**
         * Map Gravity Forms submission line_items into Paymos POST /v1/invoices products[].
         *
         * @param array<string, mixed> $submissionData
         * @return list<array{title:string, quantity:int, unit_amount:string, description?:string}>
         */
        private function map_line_items_to_products(array $submissionData, string $currency): array
        {
            if (!isset($submissionData['line_items']) || !is_array($submissionData['line_items'])) {
                return [];
            }

            $minorUnits = Paymos_GF_Catalog::currencyMinorUnits($currency) ?? 2;
            $products = [];

            foreach (array_slice($submissionData['line_items'], 0, 50) as $item) {
                if (!is_array($item)) {
                    continue;
                }
                $name = isset($item['name']) && is_string($item['name']) ? trim($item['name']) : '';
                if ($name === '' || Paymos_GF_Redactor::containsControlChar($name)) {
                    continue;
                }
                $qty = filter_var($item['quantity'] ?? 1, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($qty)) {
                    continue;
                }
                $rawPrice = $item['unit_price'] ?? null;
                if (is_bool($rawPrice) || (!is_string($rawPrice) && !is_int($rawPrice) && !is_float($rawPrice))) {
                    continue;
                }
                $unitStr = is_string($rawPrice) ? trim($rawPrice) : number_format((float) $rawPrice, $minorUnits, '.', '');
                if (!Paymos_GF_Validation::isValidNonNegativeDecimal($unitStr)) {
                    continue;
                }

                $product = [
                    'title'       => Paymos_GF_Redactor::utf8Substr($name, 0, 200),
                    'quantity'    => $qty,
                    'unit_amount' => $unitStr,
                ];
                if (isset($item['description']) && is_string($item['description'])) {
                    $desc = trim($item['description']);
                    if ($desc !== '' && !Paymos_GF_Redactor::containsControlChar($desc)) {
                        $product['description'] = Paymos_GF_Redactor::utf8Substr($desc, 0, 2000);
                    }
                }
                $products[] = $product;
            }

            return $products;
        }

        private function store_entry_meta(int $entryId, string $key, string $value): void
        {
            if (function_exists('gform_update_meta')) {
                gform_update_meta($entryId, $key, $value);
            }
        }

        private function get_entry_meta_string(int $entryId, string $key): string
        {
            if (!function_exists('gform_get_meta')) {
                return '';
            }
            $val = gform_get_meta($entryId, $key);

            return is_scalar($val) ? trim((string) $val) : '';
        }

        private function record_invoice_entry_mapping(string $invoiceId, int $entryId): void
        {
            $key = self::invoiceMapOptionKey($invoiceId);
            if (function_exists('add_option') && add_option($key, $entryId, '', false)) {
                return;
            }
            if (function_exists('update_option')) {
                update_option($key, $entryId, false);
            }
        }

        private function lookup_entry_id_by_invoice(string $invoiceId): ?int
        {
            if (!function_exists('get_option')) {
                return null;
            }

            return Paymos_GF_Event_Dedup_Store::parsePositiveOptionInt(
                get_option(self::invoiceMapOptionKey($invoiceId), false)
            );
        }

        /**
         * @return array<string, mixed>|null
         */
        private function load_entry(int $entryId): ?array
        {
            if (!class_exists('GFAPI') || !method_exists('GFAPI', 'get_entry')) {
                return null;
            }
            $entry = GFAPI::get_entry($entryId);
            if (!is_array($entry) || (function_exists('is_wp_error') && is_wp_error($entry))) {
                return null;
            }

            return $entry;
        }

        /**
         * @param array<string, mixed> $settings
         * @return list<string>
         */
        private function collectSensitiveValues(array $settings): array
        {
            $secrets = [];
            foreach (['api_key', 'api_secret', 'webhook_secret', 'previous_webhook_secret'] as $k) {
                if (isset($settings[$k]) && is_string($settings[$k]) && $settings[$k] !== '') {
                    $secrets[] = $settings[$k];
                }
            }

            return $secrets;
        }

        /**
         * @param list<string> $secrets
         */
        private function log_redacted_error(string $message, array $secrets = []): void
        {
            $safe = Paymos_GF_Redactor::sanitizeForDisplay($message, $secrets);
            if (method_exists($this, 'log_error')) {
                $this->log_error($safe);
            }
        }

        /**
         * @param array<string, mixed> $result
         * @return array<string, mixed>
         */
        private function finalize_webhook_result(array $result): array
        {
            $this->lastWebhookResult = $result;

            return $result;
        }

        /**
         * @param array{status:int, headers:array<string, string>, body:string} $response
         */
        private function emit_http_response(array $response): void
        {
            if ($this->httpEmitter !== null) {
                ($this->httpEmitter)($response);

                return;
            }
            if (!headers_sent()) {
                http_response_code($response['status']);
                foreach ($response['headers'] as $name => $value) {
                    header($name . ': ' . $value, true);
                }
            }
            echo $response['body'];
        }

        /**
         * @param array<string, mixed> $payload
         * @return array{status:int, headers:array<string, string>, body:string}
         */
        private static function json_ok_response(array $payload): array
        {
            return [
                'status'  => 200,
                'headers' => [
                    'Content-Type'           => 'application/json; charset=utf-8',
                    'X-Content-Type-Options' => 'nosniff',
                    'Cache-Control'          => 'no-store',
                ],
                'body' => json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
            ];
        }

        private static function escHtml(string $value): string
        {
            if (function_exists('esc_html')) {
                return (string) esc_html($value);
            }

            return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        }
    }
}
