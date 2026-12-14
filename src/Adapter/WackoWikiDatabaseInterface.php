<?php

declare(strict_types=1);

namespace BadBehaviour\Adapter;

/**
 * Minimal view of the database wrapper WackoWiki hands to extensions.
 *
 * WackoWiki's `$db` object is a loose wrapper around MySQLi with a
 * dynamic shape — it is not a class BadBehaviour can name. This
 * interface documents exactly the surface the adapter relies on so
 * the contract stays explicit and reviewable.
 *
 * The interface is a *documentation* contract: the real WackoWiki
 * object satisfies it structurally but does not implement it, so the
 * adapter stores it as `object` and narrows it with this type.
 */
interface WackoWikiDatabaseInterface
{
	/**
	 * Table prefix used by the wiki (e.g. 'wacko_').
	 */
	public string $table_prefix
	{
		get;
	}

	/**
	 * Address the wiki uses for abuse reports.
	 */
	public string $abuse_email
	{
		get;
	}

	/**
	 * Database driver used by the wiki (for example 'mysqli' or 'pgsql').
	 */
	public string $db_driver
	{
		get;
	}

	/**
	 * Whether the wiki runs on SQLite instead of MySQL.
	 */
	public bool $is_sqlite
	{
		get;
	}

	/**
	 * Run a raw SQL statement.
	 *
	 * @return mixed Query handle (or false on failure)
	 */
	public function ll_query(string $sql);

	/**
	 * Fetch the next row of a result set as an associative array.
	 *
	 * @param mixed $result
	 * @return array<string, mixed>|null
	 */
	public function fetch_assoc($result);

	/**
	 * Quote a value for safe interpolation into a statement.
	 *
	 * @param mixed ...$args
	 */
	public function q(...$args): string;

	/**
	 * Run a query and return its first row.
	 *
	 * @return array<string, mixed>|null
	 */
	public function load_single(string $sql, bool $assoc = false): ?array;

	/**
	 * Run a query and return all rows.
	 *
	 * @return list<array<string, mixed>>
	 */
	public function load_all(string $sql, bool $assoc = false): array;

	/**
	 * Number of rows affected by a statement.
	 *
	 * PDO PostgreSQL needs the statement result; connection-based drivers may
	 * ignore it and continue to report their most recent statement.
	 */
	public function affected_rows(mixed $result = null): int;
}
