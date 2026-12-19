<?php

/**
 * PHPUnit & Standalone Test Bootstrap for Paymos Payments for Gravity Forms.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    define('ABSPATH', dirname(__DIR__) . '/');
}
if (!defined('GRAVITYFORMS_PAYMOS_STANDALONE')) {
    define('GRAVITYFORMS_PAYMOS_STANDALONE', true);
}

require_once __DIR__ . '/Stubs/GravityFormsWordPressStubs.php';
require_once dirname(__DIR__) . '/gravityforms-paymos.php';

GF_Paymos_Bootstrap::load();
