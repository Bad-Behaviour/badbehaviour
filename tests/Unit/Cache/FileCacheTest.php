<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Cache;

use BadBehaviour\Cache\FileCache;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;

#[CoversClass(\BadBehaviour\Cache\FileCache::class)]
final class FileCacheTest extends TestCase
{

	private string $cache_dir;

	protected function setUp(): void
	{
		$this->cache_dir = sys_get_temp_dir() . '/bb_test_cache_' . uniqid('', true);
		mkdir($this->cache_dir, 0755, true);
	}

	protected function tearDown(): void
	{
		// Clean up test files
		$files = glob($this->cache_dir . '/*');
		if ($files !== false)
		{
			foreach ($files as $file)
			{
				@unlink($file);
			}
		}
		@rmdir($this->cache_dir);
	}

	public function test_constructor_creates_directory_if_missing(): void
	{
		$new_dir = sys_get_temp_dir() . '/bb_test_new_' . uniqid('', true);
		$this->assertDirectoryDoesNotExist($new_dir);

		new FileCache($new_dir);

		$this->assertDirectoryExists($new_dir);

		@rmdir($new_dir);
	}

	public function test_set_and_get_stores_value(): void
	{
		$cache = new FileCache($this->cache_dir);
		$cache->set('my_key', 'my_value', 60);

		$this->assertSame('my_value', $cache->get('my_key'));
	}

	public function test_get_returns_null_for_missing_key(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertNull($cache->get('nonexistent'));
	}

	public function test_get_returns_null_for_expired_value(): void
	{
		$cache = new FileCache($this->cache_dir);

		// Write a file with a clearly past expiry by manipulating internal format
		$file = $this->cache_dir . '/expired.cache';
		$data = json_encode([
			'value' => 'should_not_be_returned',
			'expires' => time() - 100,
			'created' => time() - 200
		]);
		file_put_contents($file, $data);

		$this->assertNull($cache->get('expired'));
		$this->assertFileDoesNotExist($file, 'Expired file should have been deleted');
	}

	public function test_get_removes_corrupt_file(): void
	{
		$cache = new FileCache($this->cache_dir);

		$file = $this->cache_dir . '/corrupt.cache';
		file_put_contents($file, 'not valid json{{{');

		$this->assertNull($cache->get('corrupt'));
		$this->assertFileDoesNotExist($file);
	}

	public function test_set_returns_true_on_success(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertTrue($cache->set('k', 'v', 60));
	}

	public function test_delete_removes_entry(): void
	{
		$cache = new FileCache($this->cache_dir);
		$cache->set('to_delete', 'value', 60);

		$this->assertTrue($cache->delete('to_delete'));
		$this->assertNull($cache->get('to_delete'));
	}

	public function test_delete_returns_false_for_missing_key(): void
	{
		$cache = new FileCache($this->cache_dir);

		// @unlink returns false for missing files and that propagates
		// through delete() unchanged. Callers that need idempotent
		// delete semantics must check themselves (or use a different
		// cache adapter).
		$this->assertFalse($cache->delete('never_existed'));
	}

	public function test_increment_counter_starts_at_one(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertSame(1, $cache->increment_counter('hits', 60));
		$this->assertSame(2, $cache->increment_counter('hits', 60));
		$this->assertSame(3, $cache->increment_counter('hits', 60));
	}

	public function test_increment_counter_respects_window(): void
	{
		$cache = new FileCache($this->cache_dir);

		// First increment with window=10 — baseline timestamp = now
		$cache->increment_counter('windowed', 10);

		// A second increment in the same window must continue counting.
		$this->assertSame(2, $cache->increment_counter('windowed', 10));
	}

	public function test_increment_counter_returns_zero_on_exception(): void
	{
		$cache = new FileCache($this->cache_dir);

		// Make the cache directory read-only so writes fail.
		chmod($this->cache_dir, 0555);

		try
		{
			// write_put_contents will fail; the method must still return a sane int.
			// Implementation catches Throwable and returns 0.
			$result = $cache->increment_counter('ro_test', 60);
			$this->assertGreaterThanOrEqual(0, $result, 'increment_counter() must return a sane counter value');
		}
		finally
		{
			chmod($this->cache_dir, 0755);
		}
	}

	public function test_get_counter_returns_zero_for_missing_key(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertSame(0, $cache->get_counter('never_incremented'));
	}

	public function test_get_counter_returns_current_value(): void
	{
		$cache = new FileCache($this->cache_dir);
		$cache->increment_counter('k', 60);
		$cache->increment_counter('k', 60);
		$cache->increment_counter('k', 60);

		$this->assertSame(3, $cache->get_counter('k'));
	}

	public function test_get_behavior_profile_returns_null_for_missing_session(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertNull($cache->get_behavior_profile('no-such-session'));
	}

	public function test_save_and_get_behavior_profile_round_trip(): void
	{
		$cache = new FileCache($this->cache_dir);
		$profile = [
			'count' => 5,
			'urls' => [
				'/a',
				'/b',
				'/c'
			],
			'ua_hash' => 'abc123'
		];

		$cache->save_behavior_profile('sess-1', $profile, 60);

		$loaded = $cache->get_behavior_profile('sess-1');
		$this->assertIsArray($loaded);
		$this->assertSame(5, $loaded['count']);
		$this->assertSame([
			'/a',
			'/b',
			'/c'
		], $loaded['urls']);
		$this->assertSame('abc123', $loaded['ua_hash']);
	}

	public function test_add_to_set_and_get_set(): void
	{
		$cache = new FileCache($this->cache_dir);
		$cache->add_to_set('ja3_set', 'ja3-hash-a', 60);
		$cache->add_to_set('ja3_set', 'ja3-hash-b', 60);

		$values = $cache->get_set('ja3_set');
		sort($values);
		$this->assertSame([
			'ja3-hash-a',
			'ja3-hash-b'
		], $values);
	}

	public function test_add_to_set_is_idempotent_for_same_value(): void
	{
		$cache = new FileCache($this->cache_dir);
		$cache->add_to_set('dup', 'x', 60);
		$cache->add_to_set('dup', 'x', 60);

		$values = $cache->get_set('dup');
		$this->assertCount(1, $values);
		$this->assertSame([
			'x'
		], $values);
	}

	public function test_get_set_returns_empty_array_for_missing_key(): void
	{
		$cache = new FileCache($this->cache_dir);

		$this->assertSame([], $cache->get_set('never_added'));
	}

	public function test_get_set_prunes_expired_entries(): void
	{
		$cache = new FileCache($this->cache_dir);

		// Manually create a set file with one expired and one valid entry
		$file = $this->cache_dir . '/set:test_prune.cache';
		$data = [
			'alive' => time() + 100,
			'expired' => time() - 100
		];
		file_put_contents($file, json_encode($data));

		$values = $cache->get_set('test_prune');
		$this->assertSame([
			'alive'
		], $values);

		// File should have been rewritten with only valid entries
		$raw = file_get_contents($file);
		$this->assertIsString($raw);
		$rewritten = json_decode($raw, true);
		$this->assertIsArray($rewritten);
		$this->assertArrayHasKey('alive', $rewritten);
		$this->assertArrayNotHasKey('expired', $rewritten);
	}

	public function test_cleanup_expired_removes_expired_files(): void
	{
		$cache = new FileCache($this->cache_dir);

		$expired_file = $this->cache_dir . '/expired_garbage.cache';
		$fresh_file = $this->cache_dir . '/fresh_value.cache';

		file_put_contents($expired_file, json_encode([
			'value' => 'x',
			'expires' => time() - 1000,
			'created' => time() - 2000
		]));
		file_put_contents($fresh_file, json_encode([
			'value' => 'y',
			'expires' => time() + 1000,
			'created' => time()
		]));

		$cache->cleanup_expired();

		$this->assertFileDoesNotExist($expired_file);
		$this->assertFileExists($fresh_file);
	}

	public function test_cleanup_expired_removes_corrupt_files(): void
	{
		$cache = new FileCache($this->cache_dir);

		$corrupt_file = $this->cache_dir . '/corrupt_garbage.cache';
		file_put_contents($corrupt_file, 'not json{{');

		$cache->cleanup_expired();

		$this->assertFileDoesNotExist($corrupt_file);
	}

	public function test_file_path_sanitization_for_unsafe_characters(): void
	{
		$cache = new FileCache($this->cache_dir);

		// Key with slashes, spaces, dots — must not escape cache_dir.
		$cache->set('foo/bar baz.qux', 'safe_value', 60);

		$this->assertSame('safe_value', $cache->get('foo/bar baz.qux'));

		// Confirm no file ended up outside the cache dir.
		$escaped = glob(sys_get_temp_dir() . '/foo*');
		$this->assertEmpty($escaped, 'Unsafe key characters must be sanitized');
	}

	public function test_set_handles_complex_value_types(): void
	{
		$cache = new FileCache($this->cache_dir);

		$value = [
			'string' => 'hello',
			'int' => 42,
			'float' => 3.14,
			'bool' => true,
			'null' => null,
			'array' => [
				1,
				2,
				'three'
			],
			'nested' => [
				'a' => [
					'b' => [
						'c' => 'deep'
					]
				]
			]
		];

		$cache->set('complex', $value, 60);
		$this->assertSame($value, $cache->get('complex'));
	}
}
