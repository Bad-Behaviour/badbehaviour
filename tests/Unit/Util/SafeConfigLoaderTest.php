<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Util;

use BadBehaviour\Adapter\GenericAdapter;
use BadBehaviour\Core\Interfaces\AdapterInterface;
use BadBehaviour\Tests\Fixtures\Stubs\CapturingAdapter;
use BadBehaviour\Util\ErrorReporter;
use BadBehaviour\Util\SafeConfigLoader;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * Tests for SafeConfigLoader.
 *
 * Public surface:
 * - load(string $path, ?AdapterInterface $adapter = null, ?string $once_tag = null): ?array
 * - find_existing(array $candidates): ?string
 *
 * Failure paths covered:
 * 1. File does not exist → returns null, ErrorReporter::error logged
 * 2. ParseError (syntax error) → returns null, ErrorReporter::error logged
 * 3. Throwable during require → returns null, ErrorReporter::error logged
 * 4. Non-array return → returns null, ErrorReporter::error logged
 * 5. Adapter throws on log() → falls back to error_log, no propagation
 * 6. Once-tag deduplication → second call with same tag is suppressed
 * 7. Successful load → returns the array as-is
 * 8. find_existing() → first existing path, ignores nulls
 */
final class SafeConfigLoaderTest extends TestCase
{

	/** @var string[] Files created for tests; cleaned up in tearDown */
	private array $temp_files = [];

	/** @var string[] Directories created for tests; cleaned up in tearDown */
	private array $temp_dirs = [];

	protected function setUp(): void
	{
		// The static reporter gates state must be clean per test
		ErrorReporter::reset();
	}

	protected function tearDown(): void
	{
		foreach ($this->temp_files as $f)
		{
			if (is_file($f))
			{
				@unlink($f);
			}
		}
		foreach ($this->temp_dirs as $d)
		{
			if (is_dir($d))
			{
				@rmdir($d);
			}
		}
		$this->temp_files = [];
		$this->temp_dirs = [];
		ErrorReporter::reset();
	}

	// ====================================================================
	// Helpers
	// ====================================================================

	/**
	 * Create a temp file containing the given PHP source.
	 * Returns absolute path; auto-cleaned in tearDown.
	 */
	private function write_temp_php(string $contents, ?string $filename = null): string
	{
		$dir = sys_get_temp_dir() . '/bb_safe_config_loader_' . bin2hex(random_bytes(4));
		if (! @mkdir($dir, 0700, true) && ! is_dir($dir))
		{
			$this->fail("Could not create temp dir: {$dir}");
		}
		$this->temp_dirs[] = $dir;

		$name = $filename ?? ('cfg_' . bin2hex(random_bytes(4)) . '.php');
		$path = $dir . '/' . $name;
		if (file_put_contents($path, $contents) === false)
		{
			$this->fail("Could not write temp file: {$path}");
		}
		$this->temp_files[] = $path;

		return $path;
	}

	/**
	 * Capturing adapter (extends GenericAdapter so it implements
	 * CacheInterface/AdapterInterface fully).
	 */
	private function make_capturing_adapter(): CapturingAdapter
	{
		return new CapturingAdapter();
	}

	// ====================================================================
	// load(): success path
	// ====================================================================
	public function test_load_returns_array_on_success(): void
	{
		$path = $this->write_temp_php("<?php\nreturn ['logging' => true, 'verbose' => false];");

		$result = SafeConfigLoader::load($path);

		$this->assertSame([
			'logging' => true,
			'verbose' => false
		], $result, 'load() must return the array verbatim');
	}

	public function test_load_returns_empty_array(): void
	{
		$path = $this->write_temp_php("<?php\nreturn [];");

		$result = SafeConfigLoader::load($path);

		$this->assertSame([], $result);
	}

	public function test_load_returns_nested_array(): void
	{
		$expected = [
			'logging' => true,
			'reverse_proxy' => [
				'enabled' => true,
				'addresses' => [
					'10.0.0.0/8'
				]
			],
			'rate_limits' => [
				'enabled' => false,
				'global' => [
					'requests' => 1000
				]
			]
		];
		$path = $this->write_temp_php("<?php\nreturn " . var_export($expected, true) . ";");

		$result = SafeConfigLoader::load($path);

		$this->assertSame($expected, $result);
	}

	public function test_load_accepts_adapter_and_once_tag(): void
	{
		$path = $this->write_temp_php("<?php\nreturn ['k' => 'v'];");
		$adapter = $this->make_capturing_adapter();

		$result = SafeConfigLoader::load($path, $adapter, 'my-once-tag');

		$this->assertSame([
			'k' => 'v'
		], $result);
		// Success path doesn't log anything
		$this->assertCount(0, $adapter->calls);
	}

	public function test_load_accepts_null_adapter_and_null_once_tag(): void
	{
		$path = $this->write_temp_php("<?php\nreturn [1, 2, 3];");

		$result = SafeConfigLoader::load($path, null, null);

		$this->assertSame([
			1,
			2,
			3
		], $result);
	}

	public function test_load_accepts_non_array_keys(): void
	{
		// BB configs commonly have integer, string, and float values
		$expected = [
			'integer' => 42,
			'string' => 'hello',
			'float' => 3.14,
			'bool' => true,
			'null' => null
		];
		$path = $this->write_temp_php("<?php\nreturn " . var_export($expected, true) . ";");

		$this->assertSame($expected, SafeConfigLoader::load($path));
	}

	// ====================================================================
	// load(): missing file
	// ====================================================================
	public function test_load_returns_null_for_missing_file(): void
	{
		$path = '/this/path/does/not/exist/' . bin2hex(random_bytes(8)) . '.php';

		$this->assertFalse(file_exists($path));

		$result = SafeConfigLoader::load($path);

		$this->assertNull($result, 'Missing file must return null');
	}

	public function test_load_logs_error_for_missing_file(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = '/this/path/does/not/exist/' . bin2hex(random_bytes(8)) . '.php';

		SafeConfigLoader::load($path, $adapter, 'missing-file-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
		$this->assertStringContainsString('config', strtolower($adapter->calls[0]['message']));
		$this->assertSame($path, $adapter->calls[0]['context']['path']);
	}

	public function test_load_missing_file_without_adapter_does_not_throw(): void
	{
		$path = '/no/such/path/' . bin2hex(random_bytes(8)) . '.php';

		// Falls through to error_log fallback; must not throw
		$result = SafeConfigLoader::load($path, null);
		$this->assertNull($result);
	}

	// ====================================================================
	// load(): parse error
	// ====================================================================
	public function test_load_returns_null_on_parse_error(): void
	{
		// Genuine syntax error: unclosed array bracket
		$path = $this->write_temp_php("<?php\nreturn ['missing' => 1,");

		$result = SafeConfigLoader::load($path);

		$this->assertNull($result, 'ParseError must result in null');
	}

	public function test_load_logs_error_on_parse_error(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn ['k' => 'v'");

		SafeConfigLoader::load($path, $adapter, 'parse-error-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
		$this->assertStringContainsString('syntax', strtolower($adapter->calls[0]['message']));
		$this->assertSame($path, $adapter->calls[0]['context']['path']);
		$this->assertArrayHasKey('error', $adapter->calls[0]['context']);
		$this->assertArrayHasKey('line', $adapter->calls[0]['context']);
		$this->assertArrayHasKey('hint', $adapter->calls[0]['context']);
	}

	public function test_load_logs_parse_error_line_number(): void
	{
		$adapter = $this->make_capturing_adapter();
		// Multiline file with syntax error on line 3
		$contents = "<?php\n// line 2\nreturn 'no semicolon'\n";
		$path = $this->write_temp_php($contents);

		SafeConfigLoader::load($path, $adapter, 'parse-line-tag');

		$this->assertArrayHasKey('line', $adapter->calls[0]['context']);
		$this->assertIsInt($adapter->calls[0]['context']['line']);
		$this->assertGreaterThan(0, $adapter->calls[0]['context']['line']);
	}

	public function test_load_parse_error_is_recoverable(): void
	{
		// After a parse error, a second valid load must still succeed
		$bad = $this->write_temp_php("<?php\nreturn ['broken' =>", 'bad.php');
		$good = $this->write_temp_php("<?php\nreturn ['good' => true];", 'good.php');

		$this->assertNull(SafeConfigLoader::load($bad));
		$this->assertSame([
			'good' => true
		], SafeConfigLoader::load($good));
	}

	// ====================================================================
	// load(): exception during require
	// ====================================================================
	public function test_load_returns_null_on_runtime_exception_in_config(): void
	{
		// File that throws a RuntimeException during require
		$contents = <<<'PHP'
		<?php
		throw new \RuntimeException('misconfigured');
		PHP;
		$path = $this->write_temp_php($contents);

		$result = SafeConfigLoader::load($path);

		$this->assertNull($result);
	}

	public function test_load_returns_null_on_any_throwable_in_config(): void
	{
		// Throwing a non-RuntimeException (e.g., TypeError, LogicException)
		$contents = <<<'PHP'
		<?php
		if (true)
		{
			throw new \LogicException('logic-boom');
		}
		PHP;
		$path = $this->write_temp_php($contents);

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_logs_error_on_runtime_exception(): void
	{
		$adapter = $this->make_capturing_adapter();
		$contents = "<?php\nthrow new \\RuntimeException('boom');";
		$path = $this->write_temp_php($contents);

		SafeConfigLoader::load($path, $adapter, 'runtime-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
		$this->assertStringContainsString('failed', strtolower($adapter->calls[0]['message']));
		$this->assertSame($path, $adapter->calls[0]['context']['path']);
		$this->assertArrayHasKey('error', $adapter->calls[0]['context']);
		$this->assertSame(\RuntimeException::class, $adapter->calls[0]['context']['exception_class']);
	}

	public function test_load_logs_error_on_unexpected_throwable(): void
	{
		$adapter = $this->make_capturing_adapter();
		$contents = "<?php\nthrow new \\TypeError('type-boom');";
		$path = $this->write_temp_php($contents);

		SafeConfigLoader::load($path, $adapter, 'unexpected-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame(\TypeError::class, $adapter->calls[0]['context']['exception_class']);
	}

	public function test_load_recover_after_exception(): void
	{
		// After a runtime exception in config, a clean config still loads
		$bad = $this->write_temp_php("<?php\nthrow new \\Exception('x');", 'bad.php');
		$good = $this->write_temp_php("<?php\nreturn ['recovered' => true];", 'good.php');

		$this->assertNull(SafeConfigLoader::load($bad));
		$this->assertSame([
			'recovered' => true
		], SafeConfigLoader::load($good));
	}

	// ====================================================================
	// load(): non-array return
	// ====================================================================
	public function test_load_returns_null_for_scalar_return(): void
	{
		$path = $this->write_temp_php("<?php\nreturn 'a string';");

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_returns_null_for_integer_return(): void
	{
		$path = $this->write_temp_php("<?php\nreturn 42;");

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_returns_null_for_boolean_return(): void
	{
		$path = $this->write_temp_php("<?php\nreturn true;");

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_returns_null_for_null_return(): void
	{
		$path = $this->write_temp_php("<?php\nreturn null;");

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_returns_null_for_object_return(): void
	{
		$contents = "<?php\nreturn new \\stdClass();";
		$path = $this->write_temp_php($contents);

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_logs_error_for_non_array_return(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn 'oops';");

		SafeConfigLoader::load($path, $adapter, 'non-array-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
		$this->assertStringContainsString('array', strtolower($adapter->calls[0]['message']));
		$this->assertSame($path, $adapter->calls[0]['context']['path']);
		$this->assertSame('string', $adapter->calls[0]['context']['actual_type']);
		$this->assertArrayHasKey('hint', $adapter->calls[0]['context']);
	}

	public function test_load_non_array_log_includes_actual_type(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn 99;");

		SafeConfigLoader::load($path, $adapter, 'type-tag');

		$this->assertSame('integer', $adapter->calls[0]['context']['actual_type']);
	}

	// ====================================================================
	// load(): adapter resilience
	// ====================================================================
	public function test_load_does_not_crash_when_adapter_logger_throws(): void
	{
		$adapter = $this->make_capturing_adapter();
		$adapter->throw_on_log = true;

		// Must fall back to error_log; must NOT propagate the exception
		$result = SafeConfigLoader::load('/no/such/path/' . bin2hex(random_bytes(8)) . '.php', $adapter, 'crash-tag');

		$this->assertNull($result);
		$this->assertCount(0, $adapter->calls); // adapter logger rejected everything
	}

	public function test_load_without_adapter_does_not_crash_on_any_failure(): void
	{
		// Missing file, no adapter — must not throw, must return null
		$result = SafeConfigLoader::load('/no/such/path/' . bin2hex(random_bytes(8)) . '.php', null);
		$this->assertNull($result);
	}

	public function test_load_parse_error_with_null_adapter_does_not_crash(): void
	{
		$path = $this->write_temp_php("<?php\nreturn [,,");

		$this->assertNull(SafeConfigLoader::load($path, null));
	}

	// ====================================================================
	// load(): once-tag dedup
	// ====================================================================
	public function test_load_once_tag_suppresses_repeated_errors(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn ['ok' => 1];", 'good.php');
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		// First: missing-file call logs
		SafeConfigLoader::load($missing, $adapter, 'shared-tag');
		// Second: same tag, different file — still suppressed
		SafeConfigLoader::load($missing, $adapter, 'shared-tag');

		$this->assertCount(1, $adapter->calls);
	}

	public function test_load_different_once_tags_are_independent(): void
	{
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		SafeConfigLoader::load($missing, $adapter, 'tag-a');
		SafeConfigLoader::load($missing, $adapter, 'tag-b');
		SafeConfigLoader::load($missing, $adapter, 'tag-a'); // suppressed
		SafeConfigLoader::load($missing, $adapter, 'tag-c');

		$this->assertCount(3, $adapter->calls);
	}

	public function test_load_null_once_tag_is_not_deduped(): void
	{
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		SafeConfigLoader::load($missing, $adapter, null);
		SafeConfigLoader::load($missing, $adapter, null);
		SafeConfigLoader::load($missing, $adapter, null);

		$this->assertCount(3, $adapter->calls);
	}

	public function test_load_once_tag_across_failure_modes(): void
	{
		// Once-tag suppresses across all failure types when same tag reused
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';
		$parse_bad = $this->write_temp_php("<?php\nreturn [,");

		SafeConfigLoader::load($missing, $adapter, 'unified-tag');
		SafeConfigLoader::load($parse_bad, $adapter, 'unified-tag');
		SafeConfigLoader::load($missing, $adapter, 'unified-tag');

		$this->assertCount(1, $adapter->calls);
	}

	public function test_load_once_tag_does_not_suppress_success(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path1 = $this->write_temp_php("<?php\nreturn ['a' => 1];", 'a.php');
		$path2 = $this->write_temp_php("<?php\nreturn ['b' => 2];", 'b.php');

		// Even with the same once-tag, success-path loads do not log anyway,
		// so multiple successes with one tag yield 0 log calls.
		SafeConfigLoader::load($path1, $adapter, 'success-tag');
		SafeConfigLoader::load($path2, $adapter, 'success-tag');

		$this->assertCount(0, $adapter->calls);
	}

	// ====================================================================
	// load(): context shape (sanity)
	// ====================================================================
	public function test_load_missing_file_context_includes_path(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = '/nope/' . bin2hex(random_bytes(8));

		SafeConfigLoader::load($path, $adapter, 'ctx-tag');

		$this->assertSame($path, $adapter->calls[0]['context']['path']);
	}

	public function test_load_parse_error_context_includes_line_and_hint(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn [,");

		SafeConfigLoader::load($path, $adapter, 'hint-tag');

		$ctx = $adapter->calls[0]['context'];
		$this->assertArrayHasKey('line', $ctx);
		$this->assertIsInt($ctx['line']);
		$this->assertArrayHasKey('hint', $ctx);
		$this->assertIsString($ctx['hint']);
		$this->assertNotEmpty($ctx['hint']);
	}

	public function test_load_non_array_context_includes_hint(): void
	{
		$adapter = $this->make_capturing_adapter();
		$path = $this->write_temp_php("<?php\nreturn 'x';");

		SafeConfigLoader::load($path, $adapter, 'non-array-hint-tag');

		$ctx = $adapter->calls[0]['context'];
		$this->assertArrayHasKey('hint', $ctx);
		$this->assertStringContainsString('return', $ctx['hint']);
	}

	// ====================================================================
	// load(): adapter that doesn't implement log()
	// ====================================================================
	public function test_load_with_non_logging_adapter_falls_back(): void
	{
		// Adapter that swallows log calls — verifies SafeConfigLoader doesn't
		// crash on adapters that don't propagate to a real logger.
		$adapter = new class() extends GenericAdapter
		{

			public function log(string $level, string $message, array $context = []): void
			{
				// no-op
			}
		};

		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';
		$this->assertNull(SafeConfigLoader::load($missing, $adapter, 'no-log-tag'));
	}

	// ====================================================================
	// find_existing()
	// ====================================================================
	public function test_find_existing_returns_first_existing_path(): void
	{
		$a = $this->write_temp_php("<?php\nreturn [];", 'a.php');
		$b = $this->write_temp_php("<?php\nreturn [];", 'b.php');
		$c = $this->write_temp_php("<?php\nreturn [];", 'c.php');

		$this->assertSame($a, SafeConfigLoader::find_existing([
			$a,
			$b,
			$c
		]));
	}

	public function test_find_existing_skips_missing_files(): void
	{
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';
		$existing = $this->write_temp_php("<?php\nreturn [];", 'real.php');
		$also_missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		$this->assertSame($existing, SafeConfigLoader::find_existing([
			$missing,
			$also_missing,
			$existing
		]));
	}

	public function test_find_existing_skips_null_entries(): void
	{
		$existing = $this->write_temp_php("<?php\nreturn [];", 'real.php');

		$this->assertSame($existing, SafeConfigLoader::find_existing([
			null,
			$existing,
			null
		]));
	}

	public function test_find_existing_skips_empty_strings(): void
	{
		$existing = $this->write_temp_php("<?php\nreturn [];", 'real.php');

		$this->assertSame($existing, SafeConfigLoader::find_existing([
			'',
			$existing,
			''
		]));
	}

	public function test_find_existing_returns_null_when_nothing_exists(): void
	{
		$this->assertNull(SafeConfigLoader::find_existing([
			'/no/such/a.php',
			'/no/such/b.php',
			'/no/such/c.php'
		]));
	}

	public function test_find_existing_returns_null_for_empty_array(): void
	{
		$this->assertNull(SafeConfigLoader::find_existing([]));
	}

	public function test_find_existing_returns_null_for_all_nulls(): void
	{
		$this->assertNull(SafeConfigLoader::find_existing([
			null,
			null,
			null
		]));
	}

	public function test_find_existing_ignores_non_string_entries_defensively(): void
	{
		// Per the impl: `is_string($path)` check before file_exists()
		$existing = $this->write_temp_php("<?php\nreturn [];", 'real.php');

		// int, bool, array, object are silently skipped
		$this->assertSame($existing, SafeConfigLoader::find_existing([
			42,
			true,
			[
				'nested' => 'array'
			],
			new \stdClass(),
			null,
			$existing
		]));
	}

	public function test_find_existing_order_matters(): void
	{
		$a = $this->write_temp_php("<?php\nreturn [];", 'a.php');
		$b = $this->write_temp_php("<?php\nreturn [];", 'b.php');

		// First in the input array wins
		$this->assertSame($a, SafeConfigLoader::find_existing([
			$a,
			$b
		]));
		$this->assertSame($b, SafeConfigLoader::find_existing([
			$b,
			$a
		]));
	}

	public function test_find_existing_returns_string_type(): void
	{
		$existing = $this->write_temp_php("<?php\nreturn [];", 'real.php');

		$result = SafeConfigLoader::find_existing([
			$existing
		]);
		$this->assertIsString($result);
		$this->assertSame($existing, $result);
	}

	public function test_find_existing_empty_result_has_type_null(): void
	{
		$result = SafeConfigLoader::find_existing([
			'/no/such.php'
		]);
		$this->assertNull($result);
	}

	// ====================================================================
	// Class shape / invariants
	// ====================================================================
	public function test_class_is_final(): void
	{
		$r = new ReflectionClass(SafeConfigLoader::class);
		$this->assertTrue($r->isFinal());
	}

	public function test_class_has_private_constructor(): void
	{
		$r = new ReflectionClass(SafeConfigLoader::class);
		$c = $r->getConstructor();
		$this->assertNotNull($c);
		$this->assertTrue($c->isPrivate());
	}

	public function test_public_api_surface(): void
	{
		$r = new ReflectionClass(SafeConfigLoader::class);
		$public_methods = array_map(fn (\ReflectionMethod $m) => $m->getName(), $r->getMethods(\ReflectionMethod::IS_PUBLIC));

		$expected = [
			'load',
			'find_existing'
		];
		sort($expected);
		sort($public_methods);

		$this->assertSame($expected, $public_methods);
	}

	public function test_all_public_methods_are_static(): void
	{
		$r = new ReflectionClass(SafeConfigLoader::class);
		foreach ($r->getMethods(\ReflectionMethod::IS_PUBLIC) as $m)
		{
			$this->assertTrue($m->isStatic(), "{$m->getName()} must be static");
		}
	}

	public function test_cannot_instantiate(): void
	{
		$this->expectException(\Throwable::class);
		(new ReflectionClass(SafeConfigLoader::class))->newInstance();
	}

	// ====================================================================
	// Integration with ErrorReporter
	// ====================================================================
	public function test_load_uses_error_reporter_not_direct_error_log(): void
	{
		// Adapter should receive the log call, not PHP's error_log.
		// Verified by adapter capturing the call.
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		SafeConfigLoader::load($missing, $adapter, 'integration-tag');

		$this->assertCount(1, $adapter->calls);
	}

	public function test_load_many_errors_with_once_tag_logs_one(): void
	{
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		for ($i = 0; $i < 100; $i ++)
		{
			SafeConfigLoader::load($missing, $adapter, 'flood-tag');
		}

		$this->assertCount(1, $adapter->calls);
	}

	public function test_load_many_errors_without_once_tag_logs_all(): void
	{
		$adapter = $this->make_capturing_adapter();
		$missing = '/no/such/' . bin2hex(random_bytes(8)) . '.php';

		for ($i = 0; $i < 5; $i ++)
		{
			SafeConfigLoader::load($missing, $adapter, null);
		}

		$this->assertCount(5, $adapter->calls);
	}

	// ====================================================================
	// load(): @-suppression of ParseError (the load() uses @require)
	// ====================================================================
	public function test_load_parse_error_does_not_emit_php_warning(): void
	{
		// Even with a syntax-error file, load() must not produce
		// a PHP-level warning or notice. Use PHPUnit's strict mode.
		$path = $this->write_temp_php("<?php\nreturn [,,");

		$result = SafeConfigLoader::load($path);

		// No PHP warning emitted; if it were, PHPUnit would fail
		// under beStrictAboutOutputDuringTests="true".
		$this->assertNull($result);
	}

	// ====================================================================
	// Pathological inputs
	// ====================================================================
	public function test_load_accepts_empty_string_path(): void
	{
		// file_exists('') === false → returns null, no throw
		$this->assertNull(SafeConfigLoader::load(''));
	}

	public function test_load_accepts_directory_as_path(): void
	{
		$dir = sys_get_temp_dir() . '/bb_dir_' . bin2hex(random_bytes(4));
		@mkdir($dir, 0700, true);
		$this->temp_dirs[] = $dir;

		// Treating a directory as a file → file_exists is true but
		// require() will fail. Should return null, not crash.
		$result = SafeConfigLoader::load($dir);

		$this->assertNull($result);
	}

	public function test_load_accepts_zero_length_file(): void
	{
		$path = $this->write_temp_php('', 'empty.php');

		// Empty file: require succeeds, returns int(1), is_array fails → null
		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_accepts_file_with_no_return_statement(): void
	{
		// Valid PHP, no return → require returns int(1)
		$path = $this->write_temp_php("<?php\n\$x = 1;", 'no-return.php');

		$this->assertNull(SafeConfigLoader::load($path));
	}

	public function test_load_accepts_file_returning_array_expression(): void
	{
		// return without semicolon, e.g. computed array
		$path = $this->write_temp_php("<?php\n\$v = 1;\nreturn ['computed' => \$v];", 'computed.php');

		$this->assertSame([
			'computed' => 1
		], SafeConfigLoader::load($path));
	}
}
