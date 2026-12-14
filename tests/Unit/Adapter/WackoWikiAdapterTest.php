<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Adapter;

use BadBehaviour\Adapter\WackoWikiAdapter;
use BadBehaviour\Adapter\WackoWikiDatabaseInterface;
use BadBehaviour\Core\Result;
use BadBehaviour\Core\ResultCode;
use BadBehaviour\Util\RequestPackage;
use PHPUnit\Framework\TestCase;

/**
 * Test double for the WackoWiki $db object.
 *
 * WackoWikiAdapter uses both method-call form ($this->db->q(...), the
 * first-class callable syntax which only works for actual methods) and
 * property-call form ($this->db->ll_query(...)) on $this->db. A class
 * with real methods handles both.
 */
final class WackoWikiTestDatabase implements WackoWikiDatabaseInterface
{
	public string $table_prefix = 'wacko_';

	public string $abuse_email = 'admin@wiki.example';

	public string $db_driver = 'sqlite';

	public bool $is_sqlite = true;

	/**
	 * Test hook: replaces the default ll_query() behaviour.
	 *
	 * @var (callable(string): mixed)|null
	 */
	public $ll_query_callback = null;

	/**
	 * Every SQL statement passed to ll_query().
	 *
	 * @var list<string>
	 */
	public array $queries = [];

	/**
	 * @return mixed Query handle (or false on failure)
	 */
	public function ll_query(string $sql)
	{
		$this->queries[] = $sql;

		if ($this->ll_query_callback !== null)
		{
			return ($this->ll_query_callback)($sql);
		}

		return true;
	}

	/**
	 * @param mixed $result
	 * @return array<string, mixed>|null
	 */
	public function fetch_assoc($result)
	{
		return null;
	}

	/**
	 * @param mixed ...$args
	 */
	public function q(...$args): string
	{
		$out = [];
		foreach ($args as $arg)
		{
			$out[] = "'" . str_replace("'", "\\'", (string) $arg) . "'";
		}

		return implode(', ', $out);
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function load_single(string $sql, bool $assoc = false): ?array
	{
		return null;
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function load_all(string $sql, bool $assoc = false): array
	{
		return [];
	}

	public function affected_rows(mixed $result = null): int
	{
		return 0;
	}
}

/**
 *
 * @covers \BadBehaviour\Adapter\WackoWikiAdapter
 */
final class WackoWikiAdapterTest extends TestCase
{

	private string $tmp_dir;

	private string $original_cwd;

	private WackoWikiTestDatabase $db;

	protected function setUp(): void
	{
		$cwd = getcwd();
		$this->original_cwd = $cwd === false ? '.' : $cwd;
		$this->tmp_dir = sys_get_temp_dir() . '/bb_wacko_test_' . uniqid('', true);
		mkdir($this->tmp_dir . '/config', 0755, true);
		chdir($this->tmp_dir);

		$this->db = new WackoWikiTestDatabase();

		if (! defined('CACHE_DIR'))
		{
			define('CACHE_DIR', sys_get_temp_dir() . '/bb_wacko_cache_' . uniqid('', true));
		}
	}

	protected function tearDown(): void
	{
		chdir($this->original_cwd);
		$this->rrmdir($this->tmp_dir);
		if (defined('CACHE_DIR') && is_dir(CACHE_DIR))
		{
			$this->rrmdir(CACHE_DIR);
		}
	}

	private function rrmdir(string $dir): void
	{
		if (! is_dir($dir))
		{
			return;
		}
		foreach (scandir($dir) as $entry)
		{
			if ($entry === '.' || $entry === '..')
			{
				continue;
			}
			$path = $dir . '/' . $entry;
			if (is_dir($path))
			{
				$this->rrmdir($path);
			}
			else
			{
				@unlink($path);
			}
		}
		@rmdir($dir);
	}

	public function test_constructor_creates_cache_directory(): void
	{
		new WackoWikiAdapter($this->db);
		$this->assertDirectoryExists(CACHE_DIR . '/bad_behaviour/');
	}

	public function test_state_machine_is_internally_consistent(): void
	{
		// The safe_mode / config_loaded flags are ALWAYS opposite after
		// get_settings() runs — that's the invariant. Whether config
		// resolves depends on CONFIG_DIR (which may already be defined
		// by the test bootstrap) and CWD, both of which are environmental.
		$adapter = new WackoWikiAdapter($this->db);
		$adapter->get_settings();

		$this->assertSame($adapter->is_safe_mode(), ! $adapter->is_config_loaded(), 'safe_mode and config_loaded must be opposite booleans');
	}

	public function test_get_settings_returns_log_table_with_prefix(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$settings = $adapter->get_settings();

		$this->assertArrayHasKey('log_table', $settings);
		$this->assertSame('wacko_bad_behaviour', $settings['log_table']);
	}

	public function test_get_settings_uses_configured_log_table_prefix(): void
	{
		$this->db->table_prefix = 'custom_';
		$adapter = new WackoWikiAdapter($this->db);
		$settings = $adapter->get_settings();

		$this->assertSame('custom_bad_behaviour', $settings['log_table']);
	}

	public function test_get_whitelist_returns_empty_defaults_when_missing(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$whitelist = $adapter->get_whitelist();

		$this->assertSame([
			'ip' => [],
			'useragent' => [],
			'url' => [],
			'asn' => [],
			'country' => []
		], $whitelist);
	}

	public function test_get_email_returns_configured_abuse_email(): void
	{
		$this->db->abuse_email = 'security@wiki.example';
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertSame('security@wiki.example', $adapter->get_email());
	}

	public function test_get_relative_path_returns_root(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertSame('/', $adapter->get_relative_path());
	}

	public function test_get_table_schema_returns_array_for_sqlite(): void
	{
		$this->db->is_sqlite = true;
		$adapter = new WackoWikiAdapter($this->db);
		$schema = $adapter->get_table_schema('wacko_bad_behaviour');

		$this->assertStringContainsString('CREATE TABLE IF NOT EXISTS', $schema[0]);
		$this->assertStringContainsString('log_id', $schema[0]);
		$this->assertStringContainsString('user_agent', $schema[0]);
		$this->assertStringContainsString('enforcement_action', $schema[0]);
		$this->assertGreaterThan(1, count($schema));
		$this->assertStringContainsString('CREATE INDEX', $schema[1]);
	}

	public function test_get_table_schema_returns_array_for_mysql(): void
	{
		$this->db->is_sqlite = false;
		$adapter = new WackoWikiAdapter($this->db);
		$schema = $adapter->get_table_schema('wacko_bad_behaviour');

		$this->assertStringContainsString('CREATE TABLE IF NOT EXISTS', $schema[0]);
		$this->assertStringContainsString('ENGINE=InnoDB', $schema[0]);
		$this->assertStringContainsString('`log_id`', $schema[0]);
	}

	public function test_log_request_inserts_row(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$package = new RequestPackage(ip: '198.51.100.10', headers: [], headers_mixed: [
			'User-Agent' => 'UA'
		], request_method: 'GET', request_uri: '/', server_protocol: 'HTTP/1.1', request_entity: [], user_agent: 'UA');
		$result = new Result(ResultCode::ALLOWED, 'ok', $package);

		// Without a config present, get_settings() returns safe-mode
		// defaults where logging=true, so the row is written.
		$adapter->log_request($package, $result);

		$this->assertCount(1, $this->db->queries);
		$this->assertStringContainsString('INSERT INTO', $this->db->queries[0]);
	}

	public function test_log_request_does_not_throw_on_db_failure(): void
	{
		$this->db->ll_query_callback = function ($sql)
		{
			throw new \RuntimeException('DB down');
		};

		$adapter = new WackoWikiAdapter($this->db);
		$package = new RequestPackage(ip: '198.51.100.10', headers: [], headers_mixed: [
			'User-Agent' => 'Mozilla/5.0'
		], request_method: 'GET', request_uri: '/', server_protocol: 'HTTP/1.1', request_entity: [], user_agent: 'Mozilla/5.0');
		$result = new Result(ResultCode::ALLOWED, 'ok', $package);

		$adapter->log_request($package, $result);
		$this->expectNotToPerformAssertions();
	}

	public function test_query_returns_false_on_exception(): void
	{
		$this->db->ll_query_callback = function ($sql)
		{
			throw new \RuntimeException('boom');
		};

		$adapter = new WackoWikiAdapter($this->db);
		$this->assertFalse($adapter->query('SELECT 1'));
	}

	public function test_cache_get_returns_null_for_missing_key(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertNull($adapter->get('never_set'));
	}

	public function test_cache_set_and_get_round_trip(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertTrue($adapter->set('k', 'v', 60));
		$this->assertSame('v', $adapter->get('k'));
	}

	public function test_cache_delete_removes_entry(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$adapter->set('k', 'v', 60);

		$this->assertTrue($adapter->delete('k'));
		$this->assertNull($adapter->get('k'));
	}

	public function test_increment_counter_starts_at_one(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertSame(1, $adapter->increment_counter('c', 60));
		$this->assertSame(2, $adapter->increment_counter('c', 60));
	}

	public function test_get_counter_returns_current_value(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$adapter->increment_counter('c', 60);
		$adapter->increment_counter('c', 60);

		$this->assertSame(2, $adapter->get_counter('c'));
	}

	public function test_save_and_get_behavior_profile_includes_expires_field(): void
	{
		// Real behavior: save_behavior_profile injects '_expires' into
		// the stored profile so cache expiration can be enforced even
		// when get() is bypassed (e.g., direct file inspection).
		$adapter = new WackoWikiAdapter($this->db);
		$profile = [
			'count' => 7,
			'ua' => 'abc'
		];

		$this->assertTrue($adapter->save_behavior_profile('sess', $profile, 60));
		$loaded = $adapter->get_behavior_profile('sess');

		$this->assertIsArray($loaded);
		$this->assertSame(7, $loaded['count']);
		$this->assertSame('abc', $loaded['ua']);
		$this->assertArrayHasKey('_expires', $loaded);
		$this->assertGreaterThan(time(), $loaded['_expires']);
	}

	public function test_add_to_set_and_get_set(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$adapter->add_to_set('ja3', 'h1', 60);
		$adapter->add_to_set('ja3', 'h2', 60);

		$values = $adapter->get_set('ja3');
		sort($values);
		$this->assertSame([
			'h1',
			'h2'
		], $values);
	}

	public function test_get_set_prunes_expired(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$adapter->add_to_set('ja3', 'live', 60);

		// Inject an expired entry via the underlying cache file.
		$reflection = new \ReflectionClass($adapter);
		$cache_file_method = $reflection->getMethod('cache_file');
		$file = $cache_file_method->invoke($adapter, 'set:ja3');

		$raw = file_get_contents($file);
		$data = is_string($raw) ? json_decode($raw, true) : null;
		$this->assertIsArray($data);
		$data['dead'] = time() - 100;
		file_put_contents($file, json_encode($data), LOCK_EX);

		$values = $adapter->get_set('ja3');
		$this->assertSame([
			'live'
		], $values);
	}

	public function test_get_geoip_returns_null(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertNull($adapter->get_geoip('1.2.3.4'));
	}

	public function test_verify_challenge_returns_false(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$this->assertFalse($adapter->verify_challenge('response', '1.2.3.4'));
	}

	public function test_log_does_not_throw_on_circular_context(): void
	{
		$adapter = new WackoWikiAdapter($this->db);
		$ctx = [];
		$ctx['self'] = &$ctx;

		$adapter->log('error', 'circular', $ctx);
		$this->expectNotToPerformAssertions();
	}
}
