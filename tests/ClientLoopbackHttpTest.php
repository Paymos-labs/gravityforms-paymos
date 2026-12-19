<?php

/**
 * Live Loopback HTTP Tests (IPv4 127.0.0.1 and IPv6 [::1]) + WordPress wp_remote_request Transport Tests.
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

use PHPUnit\Framework\TestCase;

final class ClientLoopbackHttpTest extends TestCase
{
    /** @var list<array{proc:resource, router:string}> */
    private array $servers = [];

    protected function setUp(): void
    {
        GF_Paymos_Test_State::reset();
        $this->servers = [];
    }

    protected function tearDown(): void
    {
        foreach ($this->servers as $entry) {
            if (is_resource($entry['proc'])) {
                @proc_terminate($entry['proc']);
                @proc_close($entry['proc']);
            }
            if (is_file($entry['router'])) {
                @unlink($entry['router']);
            }
        }
        $this->servers = [];
    }

    /**
     * Spawn a temporary local PHP built-in HTTP server on the given host (127.0.0.1 or [::1]).
     */
    private function startLoopbackServer(string $host): ?string
    {
        $bindAddr = $host === '[::1]' ? 'tcp://[::1]:0' : 'tcp://127.0.0.1:0';
        $probe = @stream_socket_server($bindAddr, $errno, $errstr);
        if ($probe === false) {
            return null;
        }
        $sockName = stream_socket_get_name($probe, false);
        fclose($probe);
        if (!is_string($sockName)) {
            return null;
        }
        $lastColon = strrpos($sockName, ':');
        if ($lastColon === false) {
            return null;
        }
        $port = (int) substr($sockName, $lastColon + 1);
        if ($port <= 0) {
            return null;
        }

        $router = tempnam(sys_get_temp_dir(), 'paymos_gf_router_');
        if (!is_string($router)) {
            return null;
        }

        $routerCode = <<<'PHP'
<?php
declare(strict_types=1);

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$uri = $_SERVER['REQUEST_URI'] ?? '/';
$path = (string) parse_url($uri, PHP_URL_PATH);
$auth = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
$ts = $_SERVER['HTTP_X_REQUEST_TIMESTAMP'] ?? '';
$rawBody = file_get_contents('php://input') ?: '';

header('Content-Type: application/json; charset=utf-8');

if ($method === 'GET' && $path === '/v1/time') {
    if ($auth !== '' || $ts !== '') {
        http_response_code(400);
        echo json_encode(['status' => 400, 'code' => 'unexpected_auth', 'detail' => 'GET /v1/time must be unsigned']);
        return true;
    }
    echo json_encode(['server_time' => 1700000000]);
    return true;
}

if ($method === 'POST' && $path === '/v1/invoices') {
    if (!str_starts_with($auth, 'HMAC-SHA256 pk_test_')) {
        http_response_code(401);
        echo json_encode(['status' => 401, 'code' => 'unauthorized', 'detail' => 'Expected HMAC-SHA256 pk_test_*']);
        return true;
    }
    $decoded = json_decode($rawBody, true);
    if (($decoded['external_order_id'] ?? '') === 'bad-redirect-url') {
        http_response_code(201);
        echo json_encode([
            'invoice_id'  => 'inv_evil_1',
            'status'      => 'awaiting_client',
            'payment_url' => 'https://evil.example/invoice/inv_evil_1',
        ]);
        return true;
    }
    http_response_code(201);
    echo json_encode([
        'invoice_id'  => 'inv_loopback_1',
        'project_id'  => $decoded['project_id'] ?? 'prj_1',
        'status'      => 'awaiting_client',
        'is_test'     => true,
        'payment_url' => 'https://checkout.paymos.io/invoice/inv_loopback_1',
        'order'       => [
            'external_id' => $decoded['external_order_id'] ?? '',
            'amount'      => $decoded['amount'] ?? '',
            'currency'    => $decoded['currency'] ?? '',
        ],
    ]);
    return true;
}

if ($method === 'GET' && $path === '/v1/invoices/inv_loopback_1') {
    echo json_encode([
        'invoice_id'  => 'inv_loopback_1',
        'status'      => 'paid',
        'payment_url' => 'https://pay.paymos.io/i/inv_loopback_1',
    ]);
    return true;
}

if ($method === 'POST' && $path === '/v1/invoices/inv_loopback_1/cancel') {
    $decoded = json_decode($rawBody, true);
    echo json_encode([
        'invoice_id' => 'inv_loopback_1',
        'status'     => 'cancelled',
        'reason'     => $decoded['reason'] ?? '',
    ]);
    return true;
}

if ($method === 'GET' && $path === '/v1/balances') {
    if (!str_starts_with($auth, 'HMAC-SHA256 rk_test_')) {
        http_response_code(403);
        echo json_encode(['status' => 403, 'code' => 'permission', 'detail' => 'Payout key required']);
        return true;
    }
    echo json_encode([
        ['currency' => 'USDT', 'available' => '125.50'],
        ['currency' => 'XAUT', 'available' => '0.250000'],
    ]);
    return true;
}

if ($method === 'POST' && $path === '/v1/payment-channels') {
    $decoded = json_decode($rawBody, true);
    http_response_code(201);
    echo json_encode([
        'id'          => 'pch_1',
        'project_id'  => $decoded['project_id'] ?? '',
        'external_id' => $decoded['external_id'] ?? '',
        'status'      => 'active',
    ]);
    return true;
}

if ($method === 'GET' && $path === '/v1/invoices/inv_redirect') {
    http_response_code(302);
    header('Location: https://evil.example/steal-auth');
    echo '{}';
    return true;
}

if ($method === 'GET' && $path === '/v1/invoices/inv_oversize') {
    echo '{"invoice_id":"inv_oversize","padding":"' . str_repeat('x', 1100000) . '"}';
    return true;
}

http_response_code(404);
echo json_encode(['status' => 404, 'code' => 'not_found', 'detail' => 'Not found.']);
return true;
PHP;
        file_put_contents($router, $routerCode);

        $nullDev = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';
        $descriptors = [
            0 => ['file', $nullDev, 'r'],
            1 => ['file', $nullDev, 'w'],
            2 => ['file', $nullDev, 'w'],
        ];
        $proc = proc_open([PHP_BINARY, '-S', "{$host}:{$port}", $router], $descriptors, $pipes);
        if (!is_resource($proc)) {
            @unlink($router);

            return null;
        }
        $this->servers[] = ['proc' => $proc, 'router' => $router];

        $connectTarget = $host === '[::1]' ? 'tcp://[::1]:' . $port : 'tcp://127.0.0.1:' . $port;
        $deadline = microtime(true) + 3.0;
        while (microtime(true) < $deadline) {
            $conn = @stream_socket_client($connectTarget, $cErr, $cStr, 0.1);
            if (is_resource($conn)) {
                fclose($conn);

                return "http://{$host}:{$port}";
            }
            usleep(30000);
        }

        return null;
    }

    public function testLiveIpv4LoopbackFullApiFlowAndSecurityGuards(): void
    {
        $baseUrl = $this->startLoopbackServer('127.0.0.1');
        if ($baseUrl === null) {
            self::markTestSkipped('Unable to start IPv4 loopback test server.');
        }

        $paymentClient = new Paymos_GF_Client(
            'pk_test_loop4',
            'sk_test_loop4_secret',
            'prj_loop4',
            $baseUrl,
            10,
            null,
            static fn(): int => 1700000000,
            true,
            0,
            0,
            null,
            false
        );

        // 1. Unsigned GET /v1/time
        $timeRes = $paymentClient->getTime();
        self::assertSame(1700000000, $timeRes['server_time']);

        // 2. Signed POST /v1/invoices + payment_url verification
        $inv = $paymentClient->createInvoice([
            'project_id'        => 'prj_loop4',
            'amount'            => '25.00',
            'currency'          => 'USD',
            'external_order_id' => 'gf-1-100',
        ]);
        self::assertSame('inv_loopback_1', $inv['invoice_id']);
        self::assertSame('https://checkout.paymos.io/invoice/inv_loopback_1', $inv['payment_url']);

        // 3. Untrusted payment_url returned by upstream MUST fail closed
        $untrustedFailed = false;
        try {
            $paymentClient->createInvoice([
                'project_id'        => 'prj_loop4',
                'amount'            => '10.00',
                'currency'          => 'USD',
                'external_order_id' => 'bad-redirect-url',
            ]);
        } catch (Paymos_GF_Api_Exception $e) {
            $untrustedFailed = ($e->getErrorCode() === 'untrusted_checkout_url');
        }
        self::assertTrue($untrustedFailed);

        // 4. GET /v1/invoices/{id}
        $fetched = $paymentClient->getInvoice('inv_loopback_1');
        self::assertSame('paid', $fetched['status']);

        // 5. POST /v1/invoices/{id}/cancel
        $cancelled = $paymentClient->cancelInvoice('inv_loopback_1', 'Customer requested cancellation');
        self::assertSame('cancelled', $cancelled['status']);

        // 6. POST /v1/payment-channels (ONLY project_id + external_id)
        $channel = $paymentClient->createPaymentChannel([
            'project_id'  => 'prj_loop4',
            'external_id' => 'cust-42',
        ]);
        self::assertSame('pch_1', $channel['id']);

        // 7. 3xx redirect fails closed immediately
        $redirBlocked = false;
        try {
            $paymentClient->getInvoice('inv_redirect');
        } catch (Paymos_GF_Api_Exception $e) {
            $redirBlocked = ($e->getErrorCode() === 'redirect_blocked');
        }
        self::assertTrue($redirBlocked);

        // 8. > 1 MiB response fails closed immediately
        $oversizeBlocked = false;
        try {
            $paymentClient->getInvoice('inv_oversize');
        } catch (Paymos_GF_Api_Exception $e) {
            $oversizeBlocked = ($e->getErrorCode() === 'response_too_large');
        }
        self::assertTrue($oversizeBlocked);

        // 9. GET /v1/balances with payout rk_test_* key returns strict JSON array
        $payoutClient = new Paymos_GF_Client(
            'rk_test_loop4',
            'sk_test_loop4_secret',
            '',
            $baseUrl,
            10,
            null,
            static fn(): int => 1700000000,
            true,
            0,
            0,
            null,
            false
        );
        $balances = $payoutClient->getBalances();
        self::assertCount(2, $balances);
        self::assertSame('USDT', $balances[0]['currency']);
        self::assertSame('125.50', $balances[0]['available']);
    }

    public function testLiveIpv6LoopbackTransport(): void
    {
        $baseUrl = $this->startLoopbackServer('[::1]');
        if ($baseUrl === null) {
            self::markTestSkipped('IPv6 loopback [::1] is unavailable in this environment.');
        }

        $client = new Paymos_GF_Client(
            'pk_test_loop6',
            'sk_test_loop6_secret',
            'prj_loop6',
            $baseUrl,
            10,
            null,
            static fn(): int => 1700000000,
            true,
            0,
            0,
            null,
            false
        );

        self::assertSame(1700000000, $client->getTime()['server_time']);
        $inv = $client->createInvoice([
            'project_id'        => 'prj_loop6',
            'amount'            => '19.50',
            'currency'          => 'EUR',
            'external_order_id' => 'gf-6-200',
        ]);
        self::assertSame('inv_loopback_1', $inv['invoice_id']);
    }

    public function testStrictClientValidationAllowlistsAndWordPressTransport(): void
    {
        $wpCaptured = null;
        GF_Paymos_Test_State::$wpHttpHandler = static function (string $url, array $args) use (&$wpCaptured): array {
            $wpCaptured = ['url' => $url, 'args' => $args];

            return [
                'response' => ['code' => 200],
                'headers'  => ['content-type' => 'application/json'],
                'body'     => '{"server_time":1700000000}',
            ];
        };

        $client = new Paymos_GF_Client(
            'pk_test_wp',
            'sk_test_wp_secret',
            'prj_wp',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            null,
            static fn(): int => 1700000000,
            false,
            0,
            0,
            null,
            true
        );

        $time = $client->getTime();
        self::assertSame(1700000000, $time['server_time']);
        self::assertNotNull($wpCaptured);
        self::assertSame('https://api.paymos.io/v1/time', $wpCaptured['url']);
        self::assertTrue($wpCaptured['args']['sslverify']);
        self::assertSame(0, $wpCaptured['args']['redirection']);
        self::assertSame(Paymos_GF_Client::MAX_RESPONSE_BYTES + 1, $wpCaptured['args']['limit_response_size']);
        self::assertArrayNotHasKey('Authorization', $wpCaptured['args']['headers']);

        // Strict 8-field allowlist on createInvoice rejects extra fields (return_url, fiat_amount, etc.)
        foreach (['return_url', 'cancel_url', 'fiat_amount', 'fiat_currency', 'callback_url'] as $extra) {
            $threw = false;
            try {
                $client->buildInvoicePayload([
                    'project_id'        => 'prj_wp',
                    'amount'            => '10.00',
                    'currency'          => 'USD',
                    'external_order_id' => 'ord-1',
                    $extra              => 'x',
                ]);
            } catch (InvalidArgumentException) {
                $threw = true;
            }
            self::assertTrue($threw, "Expected createInvoice to reject unknown field {$extra}");
        }

        // Strict 2-field allowlist on createPaymentChannel rejects network
        $chThrew = false;
        try {
            $client->createPaymentChannel([
                'project_id'  => 'prj_wp',
                'external_id' => 'cust-1',
                'network'     => 'TRC20',
            ]);
        } catch (InvalidArgumentException) {
            $chThrew = true;
        }
        self::assertTrue($chThrew);

        // getInvoice enforces inv_* prefix
        $invThrew = false;
        try {
            $client->getInvoice('not_an_invoice');
        } catch (InvalidArgumentException) {
            $invThrew = true;
        }
        self::assertTrue($invThrew);

        // cancelInvoice enforces reason 1..500 codepoints
        $cancelEmptyThrew = false;
        try {
            $client->cancelInvoice('inv_123', '   ');
        } catch (InvalidArgumentException) {
            $cancelEmptyThrew = true;
        }
        self::assertTrue($cancelEmptyThrew);

        $cancelLongThrew = false;
        try {
            $client->cancelInvoice('inv_123', str_repeat('a', 501));
        } catch (InvalidArgumentException) {
            $cancelLongThrew = true;
        }
        self::assertTrue($cancelLongThrew);

        // getBalances rejects non-array JSON object response
        $payoutClient = new Paymos_GF_Client(
            'rk_test_wp',
            'sk_test_wp_secret',
            '',
            Paymos_GF_Catalog::API_BASE_URL,
            15,
            static fn(): array => ['status' => 200, 'body' => '{"USDT":"10.00"}'],
            static fn(): int => 1700000000
        );
        $balThrew = false;
        try {
            $payoutClient->getBalances();
        } catch (Paymos_GF_Api_Exception $e) {
            $balThrew = ($e->getErrorCode() === 'invalid_upstream_payload');
        }
        self::assertTrue($balThrew);
    }
}
