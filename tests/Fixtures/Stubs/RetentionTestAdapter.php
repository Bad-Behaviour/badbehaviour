<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Fixtures\Stubs;

use BadBehaviour\Configuration;
use BadBehaviour\Core\Interfaces\AdapterInterface;
use BadBehaviour\Core\Interfaces\CacheInterface;
use BadBehaviour\Core\Result;
use BadBehaviour\Util\RequestPackage;

/**
 * Minimal adapter stub for LogRetention tests.
 *
 * Implements AdapterInterface + CacheInterface with in-memory state:
 * - query() appends to $query_log and returns configurable success
 * - probe_log_table() returns the configured newest/total/error
 * - cache get/set/delete works against an in-memory array
 * - get_settings() returns the configured log_table
 *
 * Tests can assert on $adapter->queryLog to verify DELETE statements
 * were issued with the expected shape.
 */
class RetentionTestAdapter implements AdapterInterface, CacheInterface
{

	public int $rows_affected_per_query = 0;

	/**
	 * When non-null, last_query_affected_rows() returns this value instead of
	 * $rows_affected_per_query.
	 * Used to simulate adapters that genuinely
	 * cannot report affected rows (which should return null per the
	 * AdapterInterface contract).
	 */
	public ?int $rows_affected_override = null;

	/**
	 * When true, last_query_affected_rows() returns null regardless of other settings.
	 * Used to simulate adapters that genuinely cannot report affected rows.
	 */
	public bool $force_null_affected_rows = false;

	/** @var string[] SQL statements passed to query() */
	public array $query_log = [];

	/**
	 * Configurable: should query() return true (success) or false (failure)?
	 */
	public bool $query_returns_true = true;

	/** @var array<string, mixed> In-memory cache store */
	private array $cache_store = [];

	public function __construct(private string $log_table = 'bad_behaviour', private int|string|null $probe_newest = null, private int $probe_total = 0, private ?string $probe_error = null)
	{}

	// AdapterInterface — minimal stubs
	public function get_settings(): array
	{
		return [
			'log_table' => $this->log_table
		];
	}

	public function get_whitelist(): array
	{
		return [
			'ip' => [],
			'useragent' => [],
			'url' => [],
			'asn' => [],
			'country' => []
		];
	}

	public function get_email(): string
	{
		return 'test@example.com';
	}

	public function get_relative_path(): string
	{
		return '/';
	}

	public function get_table_schema(string $table_name): string
	{
		return '';
	}

	public function log_request(RequestPackage $package, Result $result): void
	{}

	public function query(string $sql): bool
	{
		$this->query_log[] = $sql;
		return $this->query_returns_true;
	}

	/**
	 * Test hook: how many rows did the most recent query() affect?
	 *
	 * Returns null when $force_null_affected_rows is true (simulates adapters
	 * that can't report affected rows). Otherwise returns $rows_affected_override
	 * if set, or $rows_affected_per_query as default.
	 */
	public function last_query_affected_rows(): ?int
	{
		if ($this->force_null_affected_rows)
		{
			return null;
		}
		if ($this->rows_affected_override !== null)
		{
			return $this->rows_affected_override;
		}
		return $this->rows_affected_per_query;
	}

	public function increment_counter(string $key, int $window): int
	{
		return 1;
	}

	public function get_counter(string $key): int
	{
		return 0;
	}

	public function get_behavior_profile(string $session_id): ?array
	{
		return null;
	}

	public function save_behavior_profile(string $session_id, array $profile, int $ttl): bool
	{
		return true;
	}

	public function add_to_set(string $key, string $value, int $ttl): bool
	{
		return true;
	}

	public function get_set(string $key): array
	{
		return [];
	}

	public function get_geoip(string $ip): ?array
	{
		return null;
	}

	public function verify_challenge(string $response, string $remote_ip): bool
	{
		return false;
	}

	public function log(string $level, string $message, array $context = []): void
	{}

	// Optional probe method — adapters opt in
	public function probe_log_table(string $table): array
	{
		return [
			'newest' => $this->probe_newest,
			'total' => $this->probe_total,
			'error' => $this->probe_error
		];
	}

	// CacheInterface — in-memory store
	public function get(string $key): mixed
	{
		if (! isset($this->cache_store[$key]))
		{
			return null;
		}
		[
			$value,
			$expires
		] = $this->cache_store[$key];
		if ($expires > 0 && $expires < time())
		{
			unset($this->cache_store[$key]);
			return null;
		}
		return $value;
	}

	public function set(string $key, mixed $value, int $ttl): bool
	{
		$this->cache_store[$key] = [
			$value,
			$ttl > 0 ? time() + $ttl : 0
		];
		return true;
	}

	public function delete(string $key): bool
	{
		unset($this->cache_store[$key]);
		return true;
	}

	// Test helpers
	public function seed_cache(string $key, mixed $value, int $ttl = 0): void
	{
		$this->cache_store[$key] = [
			$value,
			$ttl > 0 ? time() + $ttl : 0
		];
	}

	public function cache_has(string $key): bool
	{
		return isset($this->cache_store[$key]);
	}

	/**
	 * Test hook: build the schema-correct DELETE statement.
	 *
	 * Mirrors WackoWikiAdapter's behavior: age-mode issues a single
	 * DELETE WHERE date < cutoff AND check = 0, rows-mode iterates
	 * DELETE ORDER BY date ASC LIMIT chunk_size. The `check = 0` clause
	 * preserves operator-pinned rows (the retention contract — see
	 * WackoWikiAdapter::set_log_check() for the JSDoc).
	 *
	 * Tests can inspect $query_log to see what was actually issued; this
	 * method only BUILDS the SQL, it doesn't execute.
	 */
	public function build_log_retention_delete_sql(
		string $log_table,
		int $cutoff,
		string $mode,
		int $chunk_size,
		int $max_rows
		): ?string
		{
			// Defensive: sanitize the table name the same way LogRetention does.
			$safe = preg_replace('/[^a-zA-Z0-9_]/', '', $log_table);
			if ($safe === '' || $safe === null)
			{
				$safe = 'bad_behaviour';
			}

			if ($mode === 'rows')
			{
				return sprintf(
					'DELETE FROM `%s` ORDER BY `date` ASC LIMIT %d',
					$safe,
					$chunk_size
					);
			}

			// 'age' mode — default. Use gmdate() so the cutoff is in the same
			// format log_request() writes (UTC, zero-padded, lexical-order safe).
			$cutoff_str = gmdate('Y-m-d H:i:s', $cutoff);

			return sprintf(
				"DELETE FROM `%s` WHERE `date` < '%s'",
				$safe,
				$cutoff_str
				);
	}
}
