<?php

/**
 * Plugin Name: Paymos Payments for Gravity Forms
 * Plugin URI: https://paymos.io/docs/overview
 * Description: Accept USDT, USDC, USD1, DAI, and gold-backed XAUT payments in Gravity Forms via Paymos Hosted Checkout and HMAC-SHA256 signed webhooks.
 * Version: 1.0.0
 * Author: Paymos Labs
 * Author URI: https://paymos.io/
 * License: GPL-2.0-or-later
 * License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html
 * Requires at least: 6.2
 * Requires PHP: 8.1
 * Text Domain: gravityforms-paymos
 *
 * @package Paymos_GravityForms
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

if (!defined('GRAVITYFORMS_PAYMOS_VERSION')) {
    define('GRAVITYFORMS_PAYMOS_VERSION', '1.0.0');
}
if (!defined('GRAVITYFORMS_PAYMOS_FILE')) {
    define('GRAVITYFORMS_PAYMOS_FILE', __FILE__);
}
if (!defined('GRAVITYFORMS_PAYMOS_DIR')) {
    define('GRAVITYFORMS_PAYMOS_DIR', __DIR__);
}

/**
 * Zero-dependency Gravity Forms bootstrap loader (no Composer autoloader required at WordPress runtime).
 */
final class GF_Paymos_Bootstrap
{
    /**
     * Load core zero-dependency Paymos classes.
     */
    public static function load_core_classes(): void
    {
        $includes = [
            'class-paymos-catalog.php',
            'class-paymos-redactor.php',
            'class-paymos-validation.php',
            'class-paymos-problem-details.php',
            'class-paymos-signer.php',
            'class-paymos-webhook.php',
            'class-paymos-client.php',
        ];

        foreach ($includes as $file) {
            require_once GRAVITYFORMS_PAYMOS_DIR . '/includes/' . $file;
        }
    }

    /**
     * Hooked to gform_loaded: safely registers GF_Paymos_AddOn when Gravity Forms'
     * Payment Add-On Framework is available, and gracefully no-ops otherwise.
     */
    public static function load(): void
    {
        if (!class_exists('GFForms') || !method_exists('GFForms', 'include_payment_addon_framework')) {
            return;
        }

        GFForms::include_payment_addon_framework();

        if (!class_exists('GFPaymentAddOn') || !class_exists('GFAddOn')) {
            return;
        }

        self::load_core_classes();
        require_once GRAVITYFORMS_PAYMOS_DIR . '/includes/class-gf-paymos-addon.php';

        if (class_exists('GF_Paymos_AddOn', false) && method_exists('GFAddOn', 'register')) {
            GFAddOn::register('GF_Paymos_AddOn');
        }
    }
}

if (function_exists('add_action')) {
    add_action('gform_loaded', ['GF_Paymos_Bootstrap', 'load'], 5);
}

if (!function_exists('gf_paymos')) {
    /**
     * Return the active GF_Paymos_AddOn singleton when Gravity Forms is loaded, or null otherwise.
     */
    function gf_paymos(): ?GF_Paymos_AddOn
    {
        return class_exists('GF_Paymos_AddOn', false) ? GF_Paymos_AddOn::get_instance() : null;
    }
}
