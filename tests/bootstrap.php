<?php

declare(strict_types=1);

require_once __DIR__ . '/../vendor/autoload.php';

use BadBehaviour\Util\Log;

// Define constants for testing
if (! defined('BB_CORE'))
{
	define('BB_CORE', __DIR__ . '/../src');
}
if (! defined('BB_CWD'))
{
	define('BB_CWD', __DIR__ . '/..');
}
if (! defined('BB_VERSION'))
{
	define('BB_VERSION', '3.0.0-test');
}

// Ensure PHP settings for testing
ini_set('display_errors', '1');
error_reporting(E_ALL);

// Keep library diagnostics out of PHPUnit's output buffer.
//
// PHPUnit 12 captures error_log() output and replays it as test output,
// which marks every test that triggers a diagnostic as "risky". The
// library logs a lot on purpose (feed failures, rejected registry
// entries, config problems) — none of it is test output.
//
// Route it to a file instead so the messages are still available for
// debugging while staying out of the test report.
Log::set_sink(static function (string $message): void
{
	$target = sys_get_temp_dir() . '/badbehaviour-test.log';
	@file_put_contents($target, $message . "\n", FILE_APPEND | LOCK_EX);
});

// Create whitelist file for tests if it doesn't exist
$whitelist_file = __DIR__ . '/../config/bb_whitelist.conf';
if (! file_exists($whitelist_file))
{
	@mkdir(dirname($whitelist_file), 0755, true);
	file_put_contents($whitelist_file, "; Auto-generated for tests\n");
}
