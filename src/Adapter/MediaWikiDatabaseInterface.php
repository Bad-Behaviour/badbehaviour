<?php

declare(strict_types=1);

namespace BadBehaviour\Adapter;

/**
 * Minimal view of the MediaWiki database object.
 *
 * MediaWiki exposes its database through `IDatabase` (1.39+) or the
 * concrete `Database` class (older releases). BadBehaviour only needs
 * a handful of methods, so this interface documents the contract
 * without depending on a MediaWiki version.
 *
 * The interface is a *documentation* contract: the real MediaWiki
 * object satisfies it structurally but does not implement it, so the
 * adapter stores it as `object` and narrows it with this type.
 */
interface MediaWikiDatabaseInterface
{
	/**
	 * Resolve a table name, applying the wiki's table prefix.
	 */
	public function tableName(string $table_name): string;

	/**
	 * Run a SELECT and return the first row.
	 *
	 * MediaWiki's own signature differs between releases, so the
	 * arguments are left untyped here; the adapter passes the field
	 * list, the condition and the options in MediaWiki's order.
	 */
	public function selectRow(mixed ...$args): object|false;

	/**
	 * Insert a row.
	 *
	 * @param array<string, mixed> $row
	 * @param mixed                $options
	 */
	public function insert(string $table, array $row, mixed $options = []): bool;

	/**
	 * Run a raw statement.
	 */
	public function query(string $sql): mixed;

	/**
	 * Number of rows affected by the last statement.
	 */
	public function affectedRows(): int;
}
