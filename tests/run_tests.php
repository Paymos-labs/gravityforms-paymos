<?php

/**
 * Zero-dependency standalone test runner compatible with PHPUnit TestCase classes.
 *
 * Usage: php tests/run_tests.php
 *
 * @package Paymos_GravityForms
 * @license https://www.gnu.org/licenses/old-licenses/gpl-2.0.html GPL-2.0-or-later
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

declare(strict_types=1);

namespace PHPUnit\Framework {
    if (!class_exists(AssertionFailedError::class)) {
        class AssertionFailedError extends \RuntimeException
        {
        }
    }
    if (!class_exists(SkippedTestError::class)) {
        class SkippedTestError extends \RuntimeException
        {
        }
    }
    if (!class_exists(TestCase::class)) {
        abstract class TestCase
        {
            public static int $assertionCount = 0;
            private ?string $expectedExceptionClass = null;
            private ?string $expectedExceptionMessage = null;

            protected function setUp(): void
            {
            }

            protected function tearDown(): void
            {
            }

            public function runSingleTest(string $method): void
            {
                $this->expectedExceptionClass = null;
                $this->expectedExceptionMessage = null;
                $this->setUp();
                try {
                    $this->$method();
                    if ($this->expectedExceptionClass !== null) {
                        self::fail('Failed asserting that exception of type "' . $this->expectedExceptionClass . '" is thrown.');
                    }
                } catch (SkippedTestError $skip) {
                    throw $skip;
                } catch (\Throwable $e) {
                    if ($this->expectedExceptionClass === null) {
                        throw $e;
                    }
                    if (!($e instanceof $this->expectedExceptionClass)) {
                        self::fail(
                            'Expected exception ' . $this->expectedExceptionClass
                            . ', got ' . get_class($e) . ': ' . $e->getMessage()
                        );
                    }
                    self::$assertionCount++;
                    if (
                        $this->expectedExceptionMessage !== null
                        && !str_contains($e->getMessage(), $this->expectedExceptionMessage)
                    ) {
                        self::fail(
                            'Expected exception message containing "' . $this->expectedExceptionMessage
                            . '", got "' . $e->getMessage() . '"'
                        );
                    }
                } finally {
                    $this->tearDown();
                }
            }

            protected function expectException(string $className): void
            {
                $this->expectedExceptionClass = $className;
            }

            protected function expectExceptionMessage(string $substring): void
            {
                $this->expectedExceptionMessage = $substring;
            }

            protected static function markTestSkipped(string $message = ''): never
            {
                throw new SkippedTestError($message);
            }

            protected static function fail(string $message = ''): never
            {
                throw new AssertionFailedError($message !== '' ? $message : 'Assertion failed.');
            }

            protected static function assertTrue(mixed $condition, string $message = ''): void
            {
                self::$assertionCount++;
                if ($condition !== true) {
                    self::fail($message !== '' ? $message : 'Failed asserting that value is true.');
                }
            }

            protected static function assertFalse(mixed $condition, string $message = ''): void
            {
                self::$assertionCount++;
                if ($condition !== false) {
                    self::fail($message !== '' ? $message : 'Failed asserting that value is false.');
                }
            }

            protected static function assertNull(mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if ($actual !== null) {
                    self::fail($message !== '' ? $message : 'Failed asserting that value is null.');
                }
            }

            protected static function assertNotNull(mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if ($actual === null) {
                    self::fail($message !== '' ? $message : 'Failed asserting that value is not null.');
                }
            }

            protected static function assertSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if ($expected !== $actual) {
                    $detail = 'Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true);
                    self::fail($message !== '' ? ($message . ' (' . $detail . ')') : $detail);
                }
            }

            protected static function assertNotSame(mixed $expected, mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if ($expected === $actual) {
                    self::fail($message !== '' ? $message : 'Failed asserting that two values are not identical.');
                }
            }

            protected static function assertEquals(mixed $expected, mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if ($expected != $actual) {
                    $detail = 'Expected ' . var_export($expected, true) . ', got ' . var_export($actual, true);
                    self::fail($message !== '' ? ($message . ' (' . $detail . ')') : $detail);
                }
            }

            protected static function assertCount(int $expectedCount, mixed $haystack, string $message = ''): void
            {
                self::$assertionCount++;
                $actual = is_array($haystack) || $haystack instanceof \Countable ? count($haystack) : -1;
                if ($actual !== $expectedCount) {
                    self::fail($message !== '' ? $message : "Expected count {$expectedCount}, got {$actual}.");
                }
            }

            protected static function assertStringContainsString(string $needle, string $haystack, string $message = ''): void
            {
                self::$assertionCount++;
                if (!str_contains($haystack, $needle)) {
                    self::fail($message !== '' ? $message : "Failed asserting that \"{$haystack}\" contains \"{$needle}\".");
                }
            }

            protected static function assertStringNotContainsString(string $needle, string $haystack, string $message = ''): void
            {
                self::$assertionCount++;
                if (str_contains($haystack, $needle)) {
                    self::fail($message !== '' ? $message : "Failed asserting that \"{$haystack}\" does not contain \"{$needle}\".");
                }
            }

            protected static function assertArrayHasKey(int|string $key, array $array, string $message = ''): void
            {
                self::$assertionCount++;
                if (!array_key_exists($key, $array)) {
                    self::fail($message !== '' ? $message : "Failed asserting that array has key \"{$key}\".");
                }
            }

            protected static function assertArrayNotHasKey(int|string $key, array $array, string $message = ''): void
            {
                self::$assertionCount++;
                if (array_key_exists($key, $array)) {
                    self::fail($message !== '' ? $message : "Failed asserting that array does not have key \"{$key}\".");
                }
            }

            protected static function assertInstanceOf(string $expected, mixed $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if (!($actual instanceof $expected)) {
                    self::fail($message !== '' ? $message : "Failed asserting that value is instance of {$expected}.");
                }
            }

            protected static function assertLessThan(int|float $expected, int|float $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if (!($actual < $expected)) {
                    self::fail($message !== '' ? $message : "Failed asserting that {$actual} < {$expected}.");
                }
            }

            protected static function assertGreaterThan(int|float $expected, int|float $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if (!($actual > $expected)) {
                    self::fail($message !== '' ? $message : "Failed asserting that {$actual} > {$expected}.");
                }
            }

            protected static function assertGreaterThanOrEqual(int|float $expected, int|float $actual, string $message = ''): void
            {
                self::$assertionCount++;
                if (!($actual >= $expected)) {
                    self::fail($message !== '' ? $message : "Failed asserting that {$actual} >= {$expected}.");
                }
            }

            protected static function assertContains(mixed $needle, array $haystack, string $message = ''): void
            {
                self::$assertionCount++;
                if (!in_array($needle, $haystack, true)) {
                    self::fail($message !== '' ? $message : 'Failed asserting that array contains expected value.');
                }
            }

            protected static function assertNotContains(mixed $needle, array $haystack, string $message = ''): void
            {
                self::$assertionCount++;
                if (in_array($needle, $haystack, true)) {
                    self::fail($message !== '' ? $message : 'Failed asserting that array does not contain value.');
                }
            }
        }
    }
}

namespace {
    require_once __DIR__ . '/bootstrap.php';

    $testFiles = glob(__DIR__ . '/*Test.php');
    sort($testFiles);

    foreach ($testFiles as $file) {
        require_once $file;
    }

    $passed = 0;
    $skipped = 0;
    $failures = [];

    foreach (get_declared_classes() as $className) {
        if (!is_subclass_of($className, \PHPUnit\Framework\TestCase::class)) {
            continue;
        }
        $ref = new \ReflectionClass($className);
        if ($ref->isAbstract()) {
            continue;
        }
        foreach ($ref->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
            if (!str_starts_with($method->getName(), 'test')) {
                continue;
            }
            $label = $className . '::' . $method->getName();
            $instance = $ref->newInstance();
            try {
                $instance->runSingleTest($method->getName());
                $passed++;
            } catch (\PHPUnit\Framework\SkippedTestError $skip) {
                $skipped++;
                echo "SKIP {$label}: {$skip->getMessage()}\n";
            } catch (\Throwable $e) {
                $failures[] = $label . ' => ' . $e->getMessage();
                echo "FAIL {$label}: {$e->getMessage()}\n";
            }
        }
    }

    $assertions = \PHPUnit\Framework\TestCase::$assertionCount;
    echo "\nTests passed: {$passed}, skipped: {$skipped}, failed: " . count($failures) . ", assertions: {$assertions}\n";

    exit($failures === [] ? 0 : 1);
}
