<?php

namespace BadBehaviour\Core\Interfaces;

use BadBehaviour\Core\Result;
use BadBehaviour\Util\RequestPackage;

interface AdapterInterface
{
	// Configuration
	public function get_settings(): array;
	public function get_whitelist(): array;
	public function get_email(): string;
	public function get_relative_path(): string;

	// Database / Storage
	public function log_request(RequestPackage $package, Result $result): void;
	public function get_table_schema(string $table_name): string|array;
	public function probe_log_table(string $table_name): array;

	// Cache / Rate Limiting
	public function increment_counter(string $key, int $window_seconds): int;
	public function get_counter(string $key): int;
	public function delete(string $key): bool;

	// Behavioral Storage
	public function get_behavior_profile(string $session_id): ?array;
	public function save_behavior_profile(string $session_id, array $profile, int $ttl): bool;

	// Set Operations (JA3, etc.)
	public function add_to_set(string $key, string $value, int $ttl): bool;
	public function get_set(string $key): array;

	// GeoIP
	public function get_geoip(string $ip): ?array;

	// Challenge
	public function verify_challenge(string $response, string $remote_ip): bool;

	// Logging
	public function log(string $level, string $message, array $context = []): void;

	/**
	 * Number of rows affected by the most recent query().
	 *
	 * Return null when the adapter cannot determine the value (no DB,
	 * connection died, etc.). Returning a guess is worse than null —
	 * LogRetention treats null as "unknown, retry next request", which
	 * is the safe default. A wrong guess (chunk_size fallback) causes
	 * silent stalls where cleanup appears to succeed but nothing happens.
	 */
	public function last_query_affected_rows(): ?int;

	/**
	 * Build a schema-correct DELETE statement for the log retention cleanup.
	 *
	 * The adapter knows the column type of `date` (DATETIME / INT / VARCHAR / ...)
	 * and the DB dialect quirks. LogRetention hands it the cutoff timestamp
	 * and the operation mode; the adapter returns the exact SQL to execute.
	 *
	 * Return null to skip the chunk (no SQL to issue — e.g., table doesn't
	 * exist, or max_rows=0 with nothing to age-trim).
	 *
	 * @param string  $log_table  Sanitized table name (already validated by LogRetention).
	 * @param int     $cutoff     Unix timestamp; rows older than this are deleted.
	 * @param string  $mode       'age' (delete WHERE date < cutoff) or 'rows' (keep newest N).
	 * @param int     $chunk_size DELETE LIMIT for chunked deletes.
	 * @param int     $max_rows   Row-count cap (0 = no cap); only meaningful in 'rows' mode.
	 * @return string|null        Schema-correct SQL, or null to skip this chunk.
	 */
	public function build_log_retention_delete_sql(
		string $log_table,
		int $cutoff,
		string $mode,
		int $chunk_size,
		int $max_rows
	): ?string;
}
