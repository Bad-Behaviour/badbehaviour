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
 * Recording PostgreSQL double for WackoWiki's structural database contract.
 */
final class PostgreSqlWackoWikiTestDatabase implements WackoWikiDatabaseInterface
{
	public string $table_prefix = 'w_';

	public string $abuse_email = 'admin@example.test';

	public string $db_driver = 'pgsql';

	public bool $is_sqlite = false;

	/** @var list<string> */
	public array $queries = [];

	/** @var array<string, mixed>|null */
	public ?array $next_row = null;

	/** @var list<array<string, mixed>> */
	public array $next_rows = [];

	public mixed $query_result;

	public int $affected_row_count = 3;

	/** @var list<mixed> */
	public array $affected_results = [];

	public bool $throw_on_query = false;

	public bool $throw_on_load_single = false;

	public bool $throw_on_load_all = false;

	public bool $throw_on_affected_rows = false;

	public function __construct()
	{
		$this->query_result = new \stdClass();
	}

	/**
	 * @return mixed Query handle (or false on failure)
	 */
	public function ll_query(string $sql)
	{
		$this->queries[] = $sql;

		if ($this->throw_on_query)
		{
			throw new \RuntimeException('PostgreSQL query failed');
		}

		return $this->query_result;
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
		$quoted = [];

		foreach ($args as $arg)
		{
			$quoted[] = "'" . str_replace("'", "''", (string) $arg) . "'";
		}

		return implode(', ', $quoted);
	}

	/**
	 * @return array<string, mixed>|null
	 */
	public function load_single(string $sql, bool $assoc = false): ?array
	{
		$this->queries[] = $sql;

		if ($this->throw_on_load_single)
		{
			throw new \RuntimeException('PostgreSQL row query failed');
		}

		return $this->next_row;
	}

	/**
	 * @return list<array<string, mixed>>
	 */
	public function load_all(string $sql, bool $assoc = false): array
	{
		$this->queries[] = $sql;

		if ($this->throw_on_load_all)
		{
			throw new \RuntimeException('PostgreSQL list query failed');
		}

		return $this->next_rows;
	}

	public function affected_rows(mixed $result = null): int
	{
		$this->affected_results[] = $result;

		if ($this->throw_on_affected_rows)
		{
			throw new \RuntimeException('PostgreSQL affected-row count failed');
		}

		return $this->affected_row_count;
	}
}

/**
 * Adapter test seam with deterministic settings and host resolution.
 */
final class PostgreSqlWackoWikiTestAdapter extends WackoWikiAdapter
{
	public bool $logging = true;

	public string $log_table = 'w_bad_behaviour';

	public function get_settings(): array
	{
		return [
			'logging' => $this->logging,
			'log_table' => $this->log_table,
		];
	}

	protected function resolve_host(string $ip): string
	{
		return 'example.test';
	}
}

/**
 * @covers \BadBehaviour\Adapter\WackoWikiAdapter
 */
final class WackoWikiPostgreSqlAdapterTest extends TestCase
{
	private PostgreSqlWackoWikiTestDatabase $db;

	private PostgreSqlWackoWikiTestAdapter $adapter;

	private string $tmp_dir;

	private string $original_cwd;

	protected function setUp(): void
	{
		$cwd = getcwd();
		$this->original_cwd = $cwd === false ? '.' : $cwd;
		$this->tmp_dir = sys_get_temp_dir() . '/bb_wacko_pgsql_test_' . uniqid('', true);
		mkdir($this->tmp_dir . '/config', 0755, true);
		chdir($this->tmp_dir);

		$this->db = new PostgreSqlWackoWikiTestDatabase();
		$this->adapter = new PostgreSqlWackoWikiTestAdapter($this->db);
	}

	protected function tearDown(): void
	{
		chdir($this->original_cwd);
		$this->remove_directory($this->tmp_dir);
	}

	private function remove_directory(string $directory): void
	{
		if (!is_dir($directory))
		{
			return;
		}

		$entries = scandir($directory);

		foreach ($entries === false ? [] : $entries as $entry)
		{
			if ($entry === '.' || $entry === '..')
			{
				continue;
			}

			$path = $directory . '/' . $entry;

			if (is_dir($path))
			{
				$this->remove_directory($path);
			}
			else
			{
				@unlink($path);
			}
		}

		@rmdir($directory);
	}

	private function package(string $method = 'GET'): RequestPackage
	{
		return new RequestPackage(
			ip: '203.0.113.7',
			headers: [],
			headers_mixed: ['X-Test' => 'yes'],
			request_method: $method,
			request_uri: '/wiki/TestPage',
			server_protocol: 'HTTP/1.1',
			request_entity: $method === 'GET' ? [] : ['field' => 'value', 'nested' => ['value']],
			user_agent: 'TestAgent/1.0',
			request_time: 0.123,
			asn: 'AS64500',
			country: 'ZZ',
			ja3: '0123456789abcdef0123456789abcdef'
		);
	}

	public function test_postgresql_driver_aliases_and_identifier_quoting(): void
	{
		foreach (['pgsql', 'postgres', 'postgresql', 'PGSQL'] as $driver)
		{
			$this->db->db_driver = $driver;
			$this->assertTrue($this->adapter->is_postgresql());
		}

		$this->assertSame('"w_bad_behaviour"', $this->adapter->quote_identifier('w_bad_behaviour'));

		$this->db->db_driver = 'mysqli';
		$this->assertFalse($this->adapter->is_postgresql());
		$this->assertSame('`w_bad_behaviour`', $this->adapter->quote_identifier('w_bad_behaviour'));
	}

	public function test_identifier_quoting_rejects_sql_fragments(): void
	{
		$this->expectException(\InvalidArgumentException::class);
		$this->adapter->quote_identifier('w_bad_behaviour"; DROP TABLE users; --');
	}

	public function test_postgresql_schema_uses_identity_and_portable_types(): void
	{
		$schema = $this->adapter->get_table_schema('w_bad_behaviour');
		$sql = implode("\n", $schema);

		$this->assertCount(10, $schema);
		$this->assertStringContainsString('CREATE TABLE IF NOT EXISTS "w_bad_behaviour"', $sql);
		$this->assertStringContainsString('"log_id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY', $sql);
		$this->assertStringContainsString('"date" TIMESTAMP WITHOUT TIME ZONE NOT NULL', $sql);
		$this->assertStringContainsString('"resolved_at" TIMESTAMP WITHOUT TIME ZONE NULL DEFAULT NULL', $sql);
		$this->assertStringContainsString('"bot_verified" SMALLINT DEFAULT 0', $sql);
		$this->assertStringContainsString('"check" SMALLINT NOT NULL DEFAULT 0', $sql);
		$this->assertStringContainsString('"request_time_ms" BIGINT', $sql);
		$this->assertStringContainsString('CREATE INDEX IF NOT EXISTS "idx_w_bad_behaviour_check" ON "w_bad_behaviour" ("check")', $sql);
		$this->assertStringNotContainsString('AUTO_INCREMENT', $sql);
		$this->assertStringNotContainsString('UNSIGNED', $sql);
		$this->assertStringNotContainsString('`', $sql);
	}

	public function test_log_insert_is_deterministic_and_uses_quoted_identifiers(): void
	{
		$package = $this->package('POST');
		$result = new Result(
			ResultCode::BLOCKED_ATTACK_PATTERN,
			"Attack's payload",
			$package,
			['bot_category' => 'malicious', 'bot_verified' => true, 'original_code' => 'blocked.original'],
			'support-key'
		);

		$sql = $this->adapter->build_log_insert_sql(
			'w_bad_behaviour',
			$package,
			$result,
			"example's.test",
			'2026-12-14 01:02:03'
		);

		$this->assertStringStartsWith('INSERT INTO "w_bad_behaviour" ("ip", "host", "date"', $sql);
		$this->assertStringContainsString("'203.0.113.7', 'example''s.test', '2026-12-14 01:02:03'", $sql);
		$this->assertStringContainsString('field: value', $sql);
		$this->assertStringContainsString('nested: Array', $sql);
		$this->assertStringContainsString("'blocked.attack_pattern'", $sql);
		$this->assertStringContainsString("'Attack''s payload'", $sql);
		$this->assertStringContainsString("'malicious', 1", $sql);
		$this->assertStringContainsString(', 123,', $sql);
		$this->assertStringContainsString(substr(hash('sha256', $package->request_uri), 0, 16), $sql);
		$this->assertStringNotContainsString('`', $sql);
	}

	public function test_log_request_executes_postgresql_insert(): void
	{
		$package = $this->package();
		$this->adapter->log_request($package, Result::allow($package));

		$this->assertCount(1, $this->db->queries);
		$this->assertStringStartsWith('INSERT INTO "w_bad_behaviour"', $this->db->queries[0]);
		$this->assertStringContainsString("'example.test'", $this->db->queries[0]);
		$this->assertSame(3, $this->adapter->last_query_affected_rows());
		$this->assertSame([$this->db->query_result], $this->db->affected_results);
	}

	public function test_log_request_honours_logging_setting(): void
	{
		$this->adapter->logging = false;
		$package = $this->package();
		$this->adapter->log_request($package, Result::allow($package));

		$this->assertSame([], $this->db->queries);
	}

	public function test_log_request_does_not_throw_on_postgresql_failure(): void
	{
		$this->db->throw_on_query = true;
		$package = $this->package();
		$this->adapter->log_request($package, Result::allow($package));

		$this->assertCount(1, $this->db->queries);
	}

	public function test_discovery_statements_cover_all_supported_dialects(): void
	{
		$this->assertSame(
			"SELECT to_regclass('w_bad_behaviour') AS name",
			$this->adapter->build_table_discovery_sql('w_bad_behaviour')
		);

		$this->db->db_driver = 'mysqli';
		$this->assertSame(
			"SHOW TABLES LIKE 'w_bad_behaviour'",
			$this->adapter->build_table_discovery_sql('w_bad_behaviour')
		);

		$this->db->db_driver = 'sqlite';
		$this->db->is_sqlite = true;
		$this->assertSame(
			"SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'w_bad_behaviour'",
			$this->adapter->build_table_discovery_sql('w_bad_behaviour')
		);
	}

	public function test_table_discovery_reads_nullable_regclass_answer(): void
	{
		$this->db->next_row = ['name' => null];
		$this->assertFalse($this->adapter->table_exists('w_bad_behaviour'));

		$this->db->next_row = ['name' => 'w_bad_behaviour'];
		$this->assertTrue($this->adapter->table_exists('w_bad_behaviour'));

		$this->assertSame([
			"SELECT to_regclass('w_bad_behaviour') AS name",
			"SELECT to_regclass('w_bad_behaviour') AS name",
		], $this->db->queries);
	}

	public function test_non_postgresql_table_discovery_retains_row_semantics(): void
	{
		$this->db->db_driver = 'mysqli';
		$this->db->next_row = null;
		$this->assertFalse($this->adapter->table_exists('w_bad_behaviour'));

		$this->db->next_row = ['name' => 'w_bad_behaviour'];
		$this->assertTrue($this->adapter->table_exists('w_bad_behaviour'));
	}

	public function test_purge_statements_and_execution_cover_all_dialects(): void
	{
		$this->assertSame('TRUNCATE TABLE "w_bad_behaviour"', $this->adapter->build_purge_sql('w_bad_behaviour'));
		$this->assertTrue($this->adapter->purge_log('w_bad_behaviour'));
		$this->assertSame(['TRUNCATE TABLE "w_bad_behaviour"'], $this->db->queries);

		$this->db->db_driver = 'sqlite';
		$this->db->is_sqlite = true;
		$this->assertSame('DELETE FROM `w_bad_behaviour`', $this->adapter->build_purge_sql('w_bad_behaviour'));

		$this->db->db_driver = 'mysqli';
		$this->db->is_sqlite = false;
		$this->assertSame('TRUNCATE TABLE `w_bad_behaviour`', $this->adapter->build_purge_sql('w_bad_behaviour'));
	}

	public function test_purge_failure_returns_false(): void
	{
		$this->db->throw_on_query = true;
		$this->assertFalse($this->adapter->purge_log('w_bad_behaviour'));
	}

	public function test_probe_uses_postgresql_identifiers_and_returns_counts(): void
	{
		$this->db->next_row = ['newest' => '2026-12-14 01:02:03', 'total' => '17'];

		$this->assertSame([
			'newest' => '2026-12-14 01:02:03',
			'total' => 17,
			'error' => null,
		], $this->adapter->probe_log_table('w_bad_behaviour'));
		$this->assertSame(
			['SELECT MAX("date") AS newest, COUNT(*) AS total FROM "w_bad_behaviour"'],
			$this->db->queries
		);
	}

	public function test_probe_handles_missing_rows_and_query_failures(): void
	{
		$this->assertSame(
			['newest' => null, 'total' => 0, 'error' => null],
			$this->adapter->probe_log_table('w_bad_behaviour')
		);

		$this->db->throw_on_load_single = true;
		$probe = $this->adapter->probe_log_table('w_bad_behaviour');
		$this->assertSame(0, $probe['total']);
		$this->assertSame('PostgreSQL row query failed', $probe['error']);
	}

	public function test_checked_delete_and_bulk_operations_use_postgresql_identifiers(): void
	{
		$this->assertTrue($this->adapter->set_log_check(7, true));
		$this->assertTrue($this->adapter->set_log_check_bulk([9, 3, 9], false));
		$this->assertTrue($this->adapter->delete_log_bulk([4, 2]));

		$this->assertSame([
			'UPDATE "w_bad_behaviour" SET "check" = 1 WHERE "log_id" = 7',
			'UPDATE "w_bad_behaviour" SET "check" = 0 WHERE "log_id" IN (3,9)',
			'DELETE FROM "w_bad_behaviour" WHERE "log_id" IN (2,4)',
		], $this->db->queries);

		$this->assertFalse($this->adapter->set_log_check(0, true));
		$this->assertFalse($this->adapter->set_log_check_bulk([], true));
		$this->assertFalse($this->adapter->delete_log_bulk([0, -1]));
		$this->assertCount(3, $this->db->queries);
	}

	public function test_bulk_operations_return_false_on_postgresql_failure(): void
	{
		$this->db->throw_on_query = true;

		$this->assertFalse($this->adapter->set_log_check(7, true));
		$this->assertFalse($this->adapter->set_log_check_bulk([7], true));
		$this->assertFalse($this->adapter->delete_log_bulk([7]));
		$this->assertFalse($this->adapter->set_log_resolved_bulk([7], true));
	}

	public function test_resolved_bulk_updates_only_unresolved_rows_when_resolving(): void
	{
		$this->assertTrue($this->adapter->set_log_resolved_bulk([9, 3], true));
		$this->assertTrue($this->adapter->set_log_resolved_bulk([9, 3], false));

		$this->assertMatchesRegularExpression(
			'/^UPDATE "w_bad_behaviour" SET "resolved_at" = \'\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\' WHERE "log_id" IN \(3,9\) AND "resolved_at" IS NULL$/',
			$this->db->queries[0]
		);
		$this->assertSame(
			'UPDATE "w_bad_behaviour" SET "resolved_at" = NULL WHERE "log_id" IN (3,9)',
			$this->db->queries[1]
		);
	}

	public function test_whitelist_bulk_uses_postgresql_query_and_preserves_existing_sections(): void
	{
		file_put_contents(
			'config/bb_whitelist.conf',
			"[ip]\nwhitelist = \"198.51.100.1\"\n\n[useragent]\nwhitelist = \"ExistingAgent\"\n\n"
		);
		$this->db->next_rows = [
			['ip' => '198.51.100.1'],
			['ip' => '203.0.113.7'],
			['ip' => ''],
		];

		$this->assertSame(1, $this->adapter->whitelist_ips_from_logs_bulk([9, 3, 9]));
		$this->assertSame(
			'SELECT DISTINCT "ip" FROM "w_bad_behaviour" WHERE "log_id" IN (3,9)',
			$this->db->queries[0]
		);

		$content = file_get_contents('config/bb_whitelist.conf');
		$this->assertIsString($content);
		$this->assertStringContainsString('ExistingAgent', $content);
		$this->assertStringContainsString('198.51.100.1', $content);
		$this->assertStringContainsString('203.0.113.7', $content);

		$this->assertSame(0, $this->adapter->whitelist_ips_from_logs_bulk([3, 9]));
	}

	public function test_whitelist_bulk_returns_zero_on_postgresql_failure(): void
	{
		$this->db->throw_on_load_all = true;
		$this->assertSame(0, $this->adapter->whitelist_ips_from_logs_bulk([7]));
	}

	public function test_row_retention_uses_primary_key_subquery_and_preserves_checked_rows(): void
	{
		$sql = $this->adapter->build_log_retention_delete_sql('w_bad_behaviour', 0, 'rows', 50, 1000);

		$this->assertSame(
			'DELETE FROM "w_bad_behaviour" WHERE "log_id" IN ('
			. 'SELECT "log_id" FROM "w_bad_behaviour" WHERE "check" = 0 '
			. 'ORDER BY "date" ASC, "log_id" ASC LIMIT 50)',
			$sql
		);
		$this->assertDoesNotMatchRegularExpression('/^DELETE\s+FROM\s+"[^"]+"\s+WHERE\s+"check"\s*=\s*0\s+ORDER\s+BY/i', $sql);
	}

	public function test_age_retention_uses_postgresql_timestamp_and_preserves_checked_rows(): void
	{
		$sql = $this->adapter->build_log_retention_delete_sql('w_bad_behaviour', 0, 'age', 50, 0);

		$this->assertSame(
			'DELETE FROM "w_bad_behaviour" WHERE "date" < \'1970-01-01 00:00:00\' AND "check" = 0',
			$sql
		);
	}

	public function test_query_tracks_postgresql_result_for_affected_rows(): void
	{
		$this->assertNull($this->adapter->last_query_affected_rows());
		$this->assertTrue($this->adapter->query('DELETE FROM "w_bad_behaviour" WHERE "check" = 0'));
		$this->assertSame(3, $this->adapter->last_query_affected_rows());
		$this->assertSame([$this->db->query_result], $this->db->affected_results);
	}

	public function test_failed_query_has_no_postgresql_affected_row_count(): void
	{
		$this->db->query_result = false;
		$this->assertFalse($this->adapter->query('DELETE FROM "w_bad_behaviour"'));
		$this->assertNull($this->adapter->last_query_affected_rows());

		$this->db->throw_on_query = true;
		$this->assertFalse($this->adapter->query('DELETE FROM "w_bad_behaviour"'));
	}

	public function test_affected_row_failure_is_unknown(): void
	{
		$this->assertTrue($this->adapter->query('DELETE FROM "w_bad_behaviour"'));
		$this->db->throw_on_affected_rows = true;
		$this->assertNull($this->adapter->last_query_affected_rows());
	}

	public function test_mysql_retention_and_affected_rows_keep_upstream_contract(): void
	{
		$this->db->db_driver = 'mysqli';
		$this->db->affected_row_count = 4;

		$this->assertSame(
			'DELETE FROM `w_bad_behaviour` WHERE `check` = 0 ORDER BY `date` ASC LIMIT 25',
			$this->adapter->build_log_retention_delete_sql('w_bad_behaviour', 0, 'rows', 25, 100)
		);
		$this->assertTrue($this->adapter->query('DELETE FROM `w_bad_behaviour`'));
		$this->assertSame(4, $this->adapter->last_query_affected_rows());
		$this->assertSame([null], $this->db->affected_results);
	}
}
