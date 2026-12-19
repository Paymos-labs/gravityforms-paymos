<?php

/**
 * Minimal WordPress and Gravity Forms Payment Add-On Framework stubs for standalone tests.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

final class GF_Paymos_Test_State
{
    /** @var array<string, mixed> */
    public static array $options = [];

    /** @var array<int, array<string, mixed>> */
    public static array $entries = [];

    /** @var array<int, array<string, mixed>> */
    public static array $entryMeta = [];

    /** @var list<array{entry_id:int, note:string}> */
    public static array $notes = [];

    /** @var list<array{type:string, entry:array<string, mixed>, action:array<string, mixed>}> */
    public static array $paymentActions = [];

    /** @var list<array{hook:string, callback:mixed, priority:int}> */
    public static array $actions = [];

    /** @var list<array{hook:string, args:list<mixed>}> */
    public static array $dispatchedActions = [];

    /** @var list<array{namespace:string, route:string, args:array<string, mixed>}> */
    public static array $restRoutes = [];

    /** @var list<string> */
    public static array $registeredAddons = [];

    /** @var callable(string, array<string, mixed>): mixed|null */
    public static $wpHttpHandler = null;

    /** @var list<array{url:string, args:array<string, mixed>}> */
    public static array $wpHttpCalls = [];

    public static bool $throwOnCompletePayment = false;
    public static string $currency = 'USD';

    public static function reset(): void
    {
        self::$options = [];
        self::$entries = [];
        self::$entryMeta = [];
        self::$notes = [];
        self::$paymentActions = [];
        self::$actions = [];
        self::$dispatchedActions = [];
        self::$restRoutes = [];
        self::$registeredAddons = [];
        self::$wpHttpHandler = null;
        self::$wpHttpCalls = [];
        self::$throwOnCompletePayment = false;
        self::$currency = 'USD';
    }
}

if (!class_exists('WP_Error', false)) {
    class WP_Error
    {
        private string $code;
        private string $message;

        public function __construct(string $code = '', string $message = '')
        {
            $this->code = $code;
            $this->message = $message;
        }

        public function get_error_code(): string
        {
            return $this->code;
        }

        public function get_error_message(): string
        {
            return $this->message;
        }
    }
}

if (!class_exists('WP_REST_Request', false)) {
    class WP_REST_Request
    {
        private string $method;
        private string $body;
        /** @var array<string, list<string>> */
        private array $headers;

        /**
         * @param array<string, string|list<string>> $headers
         */
        public function __construct(string $method = 'POST', string $body = '', array $headers = [])
        {
            $this->method = strtoupper($method);
            $this->body = $body;
            $this->headers = [];
            foreach ($headers as $name => $value) {
                $key = str_replace('-', '_', strtolower($name));
                $this->headers[$key] = is_array($value) ? array_values($value) : [$value];
            }
        }

        public function get_method(): string
        {
            return $this->method;
        }

        public function get_body(): string
        {
            return $this->body;
        }

        /**
         * @return array<string, list<string>>
         */
        public function get_headers(): array
        {
            return $this->headers;
        }
    }
}

if (!class_exists('WP_REST_Response', false)) {
    class WP_REST_Response
    {
        private mixed $data;
        private int $status;
        /** @var array<string, string> */
        private array $headers = [];

        public function __construct(mixed $data = null, int $status = 200)
        {
            $this->data = $data;
            $this->status = $status;
        }

        public function header(string $key, string $value): void
        {
            $this->headers[$key] = $value;
        }

        public function get_status(): int
        {
            return $this->status;
        }

        public function get_data(): mixed
        {
            return $this->data;
        }

        /**
         * @return array<string, string>
         */
        public function get_headers(): array
        {
            return $this->headers;
        }
    }
}

if (!function_exists('is_wp_error')) {
    function is_wp_error(mixed $thing): bool
    {
        return $thing instanceof WP_Error;
    }
}

if (!function_exists('add_action')) {
    function add_action(string $hook, mixed $callback, int $priority = 10): void
    {
        GF_Paymos_Test_State::$actions[] = [
            'hook'     => $hook,
            'callback' => $callback,
            'priority' => $priority,
        ];
    }
}

if (!function_exists('do_action')) {
    function do_action(string $hook, mixed ...$args): void
    {
        GF_Paymos_Test_State::$dispatchedActions[] = [
            'hook' => $hook,
            'args' => array_values($args),
        ];
    }
}

if (!function_exists('add_option')) {
    function add_option(string $name, mixed $value = '', string $deprecated = '', mixed $autoload = null): bool
    {
        if (array_key_exists($name, GF_Paymos_Test_State::$options)) {
            return false;
        }
        // Mirror real WordPress + MySQL LONGTEXT wp_options storage: maybe_serialize() leaves
        // scalar ints unserialized so MySQL returns them back as strings from get_option().
        GF_Paymos_Test_State::$options[$name] = is_int($value) ? (string) $value : $value;

        return true;
    }
}

if (!function_exists('delete_option')) {
    function delete_option(string $name): bool
    {
        if (!array_key_exists($name, GF_Paymos_Test_State::$options)) {
            return false;
        }
        unset(GF_Paymos_Test_State::$options[$name]);

        return true;
    }
}

if (!function_exists('get_option')) {
    function get_option(string $name, mixed $default = false): mixed
    {
        return array_key_exists($name, GF_Paymos_Test_State::$options)
            ? GF_Paymos_Test_State::$options[$name]
            : $default;
    }
}

if (!function_exists('update_option')) {
    function update_option(string $name, mixed $value, mixed $autoload = null): bool
    {
        GF_Paymos_Test_State::$options[$name] = is_int($value) ? (string) $value : $value;

        return true;
    }
}

if (!function_exists('home_url')) {
    function home_url(string $path = ''): string
    {
        return 'https://merchant-site.example' . ($path !== '' ? '/' . ltrim($path, '/') : '');
    }
}

if (!function_exists('rest_url')) {
    function rest_url(string $path = ''): string
    {
        return 'https://merchant-site.example/wp-json/' . ltrim($path, '/');
    }
}

if (!function_exists('esc_html')) {
    function esc_html(string $text): string
    {
        return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    }
}

if (!function_exists('register_rest_route')) {
    /**
     * @param array<string, mixed> $args
     */
    function register_rest_route(string $namespace, string $route, array $args = []): void
    {
        GF_Paymos_Test_State::$restRoutes[] = [
            'namespace' => $namespace,
            'route'     => $route,
            'args'      => $args,
        ];
    }
}

if (!function_exists('wp_remote_request')) {
    /**
     * @param array<string, mixed> $args
     */
    function wp_remote_request(string $url, array $args = []): mixed
    {
        GF_Paymos_Test_State::$wpHttpCalls[] = ['url' => $url, 'args' => $args];
        if (GF_Paymos_Test_State::$wpHttpHandler !== null) {
            return (GF_Paymos_Test_State::$wpHttpHandler)($url, $args);
        }

        return new WP_Error('http_request_failed', 'No stub wp_remote_request handler configured.');
    }
}

if (!function_exists('wp_remote_retrieve_response_code')) {
    /**
     * @param array<string, mixed>|WP_Error $response
     */
    function wp_remote_retrieve_response_code(mixed $response): int
    {
        return is_array($response) ? (int) ($response['response']['code'] ?? 0) : 0;
    }
}

if (!function_exists('wp_remote_retrieve_body')) {
    /**
     * @param array<string, mixed>|WP_Error $response
     */
    function wp_remote_retrieve_body(mixed $response): string
    {
        return is_array($response) ? (string) ($response['body'] ?? '') : '';
    }
}

if (!function_exists('wp_remote_retrieve_headers')) {
    /**
     * @param array<string, mixed>|WP_Error $response
     * @return array<string, string>
     */
    function wp_remote_retrieve_headers(mixed $response): array
    {
        return is_array($response) && isset($response['headers']) && is_array($response['headers'])
            ? $response['headers']
            : [];
    }
}

if (!function_exists('gform_update_meta')) {
    function gform_update_meta(int $entryId, string $metaKey, mixed $metaValue): void
    {
        GF_Paymos_Test_State::$entryMeta[$entryId][$metaKey] = $metaValue;
    }
}

if (!function_exists('gform_get_meta')) {
    function gform_get_meta(int $entryId, string $metaKey): mixed
    {
        return GF_Paymos_Test_State::$entryMeta[$entryId][$metaKey] ?? false;
    }
}

if (!class_exists('GFCommon', false)) {
    class GFCommon
    {
        public static function get_currency(): string
        {
            return GF_Paymos_Test_State::$currency;
        }
    }
}

if (!class_exists('GFAPI', false)) {
    class GFAPI
    {
        /**
         * @return array<string, mixed>|WP_Error
         */
        public static function get_entry(int $entryId): array|WP_Error
        {
            if (isset(GF_Paymos_Test_State::$entries[$entryId])) {
                return GF_Paymos_Test_State::$entries[$entryId];
            }

            return new WP_Error('not_found', 'Entry not found.');
        }
    }
}

if (!class_exists('GFForms', false)) {
    class GFForms
    {
        public static bool $frameworkIncluded = false;

        public static function include_payment_addon_framework(): void
        {
            self::$frameworkIncluded = true;
        }
    }
}

if (!class_exists('GFAddOn', false)) {
    class GFAddOn
    {
        protected $_slug = '';
        /** @var array<string, string> */
        protected array $fieldErrors = [];
        /** @var list<string> */
        protected array $loggedErrors = [];
        protected bool $onPluginSettingsPage = false;
        /** @var array<string, mixed> */
        protected array $postedSettings = [];

        public function __construct()
        {
        }

        /**
         * @param array<string, mixed> $posted
         */
        public function set_posted_settings(array $posted): void
        {
            $this->postedSettings = $posted;
        }

        /**
         * @return array<string, mixed>
         */
        public function get_posted_settings(): array
        {
            return $this->postedSettings;
        }

        public static function register(string $className): void
        {
            GF_Paymos_Test_State::$registeredAddons[] = $className;
        }

        public function init(): void
        {
        }

        public function set_on_plugin_settings_page(bool $flag): void
        {
            $this->onPluginSettingsPage = $flag;
        }

        public function is_plugin_settings(string $slug): bool
        {
            return $this->onPluginSettingsPage && $slug === $this->_slug;
        }

        /**
         * @return array<string, mixed>|false
         */
        public function get_plugin_settings()
        {
            $val = get_option('gravityformsaddon_' . $this->_slug . '_settings', []);

            return is_array($val) ? $val : [];
        }

        /**
         * @return array<string, mixed>|false
         */
        public function get_current_settings()
        {
            return $this->get_plugin_settings();
        }

        /**
         * @param array<string, mixed> $settings
         */
        public function update_plugin_settings($settings): void
        {
            update_option('gravityformsaddon_' . $this->_slug . '_settings', $settings, false);
        }

        /**
         * @param array<string, mixed> $field
         */
        public function set_field_error($field, string $errorMessage = ''): void
        {
            $name = is_array($field) ? (string) ($field['name'] ?? 'unknown') : 'unknown';
            $this->fieldErrors[$name] = $errorMessage;
        }

        /**
         * @return array<string, string>
         */
        public function get_recorded_field_errors(): array
        {
            return $this->fieldErrors;
        }

        public function clear_recorded_field_errors(): void
        {
            $this->fieldErrors = [];
        }

        public function log_error(string $message): void
        {
            $this->loggedErrors[] = $message;
        }

        /**
         * @return list<string>
         */
        public function get_logged_errors(): array
        {
            return $this->loggedErrors;
        }

        public function clear_logged_errors(): void
        {
            $this->loggedErrors = [];
        }
    }
}

if (!class_exists('GFPaymentAddOn', false)) {
    class GFPaymentAddOn extends GFAddOn
    {
        /**
         * @return list<array<string, mixed>>
         */
        public function feed_settings_fields(): array
        {
            return [
                [
                    'title'  => 'Paymos Feed Settings',
                    'fields' => [
                        ['name' => 'feedName', 'label' => 'Name', 'type' => 'text'],
                        ['name' => 'transactionType', 'label' => 'Transaction Type', 'type' => 'select'],
                    ],
                ],
            ];
        }

        /**
         * @param array<string, mixed> $entry
         * @param array<string, mixed> $action
         */
        public function complete_payment(&$entry, $action): bool
        {
            if (GF_Paymos_Test_State::$throwOnCompletePayment) {
                throw new RuntimeException('Simulated database error containing sk_test_leaked999');
            }
            $entryId = (int) $entry['id'];
            $entry['payment_status'] = 'Paid';
            $entry['transaction_id'] = (string) ($action['transaction_id'] ?? '');
            $entry['payment_amount'] = $action['amount'] ?? ($entry['payment_amount'] ?? 0);
            GF_Paymos_Test_State::$entries[$entryId] = $entry;
            GF_Paymos_Test_State::$paymentActions[] = [
                'type'   => 'complete_payment',
                'entry'  => $entry,
                'action' => $action,
            ];

            return true;
        }

        /**
         * @param array<string, mixed> $entry
         * @param array<string, mixed> $action
         */
        public function fail_payment($entry, $action): bool
        {
            $entryId = (int) $entry['id'];
            $entry['payment_status'] = 'Failed';
            $entry['transaction_id'] = (string) ($action['transaction_id'] ?? '');
            GF_Paymos_Test_State::$entries[$entryId] = $entry;
            GF_Paymos_Test_State::$paymentActions[] = [
                'type'   => 'fail_payment',
                'entry'  => $entry,
                'action' => $action,
            ];

            return true;
        }

        public function add_note(int $entryId, string $note, string $noteType = ''): void
        {
            GF_Paymos_Test_State::$notes[] = [
                'entry_id' => $entryId,
                'note'     => $note,
            ];
        }
    }
}
