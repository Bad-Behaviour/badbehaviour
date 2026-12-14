<?php

declare(strict_types=1);

namespace BadBehaviour\Adapter;

use BadBehaviour\Core\Interfaces\AdapterInterface;
use BadBehaviour\Core\Interfaces\CacheInterface;
use BadBehaviour\Util\RequestPackage;
use BadBehaviour\Core\Result;
use BadBehaviour\Configuration;
use BadBehaviour\Util\ErrorReporter;
use BadBehaviour\Util\SafeConfigLoader;
use BadBehaviour\Util\SafeMode;
use BadBehaviour\Util\Log;
use BadBehaviour\Util\Whitelist;

if (!defined('CACHE_DIR'))
{
	define('CACHE_DIR', sys_get_temp_dir() . '/badbehaviour_cache');
}

class WackoWikiAdapter implements AdapterInterface, CacheInterface
{
	/**
	 * The wiki database object.
	 *
	 * Stored as `object` because WackoWiki exposes its own database
	 * wrapper; the PHPDoc narrows it to the documented contract.
	 *
	 * @var WackoWikiDatabaseInterface
	 */
	private object $db;

	private string $cache_dir;
	private bool $safe_mode = false;
	private bool $config_loaded = false;

	/**
	 * Result of the last statement, required by PDO PostgreSQL's rowCount().
	 */
	private mixed $last_result = null;

	/**
	 * The Configuration object — single source of truth.
	 *
	 * Set via set_configuration() after Configuration::from_array()
	 * builds it. Once set, get_settings() returns its array form
	 * instead of re-loading from disk.
	 */
	private ?\BadBehaviour\Configuration $configuration = null;

	/**
	 * @param WackoWikiDatabaseInterface $db The wiki database object
	 */
	public function __construct(object $db)
	{
		$this->db = $db;
		$this->cache_dir = CACHE_DIR . '/bad_behaviour/';
		@mkdir($this->cache_dir, 0755, true);
	}

	/**
	 * Is the adapter running in safe-mode (config missing or invalid)?
	 *
	 * Safe-mode = monitor-only: still logs traffic, but disables all
	 * active defenses (blocking, challenging, rate-limiting, etc.).
	 * This prevents a misconfigured library from breaking the host app.
	 */
	public function is_safe_mode(): bool
	{
		return $this->safe_mode;
	}

	/**
	 * Did the config load successfully (vs falling back to defaults)?
	 */
	public function is_config_loaded(): bool
	{
		return $this->config_loaded;
	}

	// =========================================================================
	// SETTINGS — Single source: config/bb_config.php
	// =========================================================================

	public function get_settings(): array
	{
		// Single source of truth: the Configuration object if injected.
		//
		// BadBehaviour calls set_configuration() after building the
		// Configuration object. Once injected, get_settings() returns
		// its array form — guaranteeing the adapter sees exactly what
		// Configuration::from_array() built.
		//
		// This prevents the divergence bug where the adapter loaded from
		// disk (with different values) while Configuration was built from
		// a different array, causing log_request() to use wrong values.
		//
		// Falls back to file loading only when no Configuration object
		// has been injected (legacy behavior for backward compatibility).
		if ($this->configuration !== null)
		{
			$config = $this->configuration->to_array();

			// INJECT adapter-specific setting that must NOT come from config
			$prefix = $this->db->table_prefix;
			$config['log_table'] = $prefix . 'bad_behaviour';

			return $config;
		}

		// Legacy fallback: load from file (CONFIG_DIR/bb_config.php)
		$file = $this->production_config_path();

		if ($file !== null)
		{
			$config = SafeConfigLoader::load($file, $this, 'bb_config_load');
			if ($config !== null)
			{
				$this->safe_mode = false;
				$this->config_loaded = true;

				// INJECT adapter-specific setting that must NOT come from config
				$prefix = $this->db->table_prefix;
				$config['log_table'] = $prefix . 'bad_behaviour';

				return $config;
			}
			// Load failed (parse error / bad return type / exception) — fall through
		}

		// No usable config found — enter safe-mode
		$this->safe_mode = true;
		$this->config_loaded = false;

		ErrorReporter::warning($this,
			'BadBehaviour config not found — running in safe-mode (monitor only)',
			[
				'expected_path' => defined('CONFIG_DIR')
				? CONFIG_DIR . '/bb_config.php'
				: 'CONFIG_DIR not defined',
				'hint' => 'Create config/bb_config.php from config/bb_config.sample.php to enable full protection',
			],
			'bb_config_missing'
			);

		return $this->safe_mode_settings();
	}

	/**
	 * Resolve the production config file location for WackoWiki.
	 *
	 * === RESOLUTION ORDER ===
	 *
	 *   1. BB_CONFIG_FILE constant (explicit override)
	 *      Set this in your WackoWiki bootstrap if the auto-resolve
	 *      heuristics don't match your install layout:
	 *
	 *          define('BB_CONFIG_FILE', __DIR__ . '/config/bb_config.php');
	 *
	 *      This is the recommended path for production — it bypasses
	 *      the fragile CONFIG_DIR-relative logic that breaks when
	 *      CONFIG_DIR is set to a relative segment like 'config'
	 *      (which is WackoWiki's default).
	 *
	 *   2. CONFIG_DIR + '/bb_config.php'
	 *      WackoWiki's CONFIG_DIR constant. Must point at a directory
	 *      that actually contains bb_config.php. If the constant is
	 *      defined but points to the wrong place (e.g., relative
	 *      'config' that doesn't resolve from the FPM CWD), this
	 *      branch logs a one-shot warning and falls through.
	 *
	 *   3. CWD-relative 'config/bb_config.php'
	 *      Legacy fallback. Works for CLI tools and test harnesses;
	 *      ambiguous in web context where PHP-FPM's CWD is the
	 *      document root, not the application root. If this hits,
	 *      log a one-shot warning suggesting the BB_CONFIG_FILE
	 *      override.
	 *
	 * The package directory is intentionally excluded as a final
	 * fallback — that file exists only as a unit-test fixture and
	 * is NOT safe for production use.
	 *
	 * === WHY THE BB_CONFIG_FILE OVERRIDE ===
	 *
	 * WackoWiki's config/constants.php defines:
	 *
	 *     const CONFIG_DIR = 'config';
	 *
	 * which is a *relative* segment. PHP-FPM workers' CWD is usually
	 * the document root, not the application root, so
	 * CONFIG_DIR . '/bb_config.php' resolves to <docroot>/config/bb_config.php
	 * — typically wrong. WackoWikiAdapter historically trusted this
	 * resolution without validation, which silently dropped the
	 * library into safe-mode in production.
	 *
	 * BB_CONFIG_FILE lets operators point at the exact file with no
	 * ambiguity. Set it once in the bootstrap and forget about it.
	 *
	 * @return string|null Absolute path to bb_config.php, or null
	 *                     if not resolvable (caller should enter safe-mode).
	 */
	private function production_config_path(): ?string
	{
		// === 1. Explicit override (recommended for production) ===
		if (defined('BB_CONFIG_FILE'))
		{
			$candidate = BB_CONFIG_FILE;

			if (!is_string($candidate) || $candidate === '')
			{
				ErrorReporter::warning($this,
					'WackoWikiAdapter: BB_CONFIG_FILE defined but empty or non-string; '
					. 'cannot locate bb_config.php',
					[
						'hint' => 'Set BB_CONFIG_FILE to the absolute path of '
						. 'bb_config.php in your bootstrap, e.g.: '
						. '`define(\'BB_CONFIG_FILE\', __DIR__ . \'/config/bb_config.php\');`',
					],
					'bb_wacko_bb_config_file_empty'
					);
			}
			elseif (!file_exists($candidate))
			{
				ErrorReporter::warning($this,
					'WackoWikiAdapter: BB_CONFIG_FILE defined but file does not exist',
					[
						'defined_path' => $candidate,
						'hint'         => 'Either create bb_config.php at this location '
						. 'or correct the BB_CONFIG_FILE definition in your bootstrap.',
					],
					'bb_wacko_bb_config_file_missing'
					);
			}
			else
			{
				return $candidate;
			}

			// Fall through to other resolution paths — the override was
			// present but invalid, so don't bail without trying.
		}

		// === 2. CONFIG_DIR + '/bb_config.php' ===
		//
		// WackoWiki sets CONFIG_DIR in config/constants.php. The historical
		// value is the relative segment 'config', which doesn't resolve
		// correctly under PHP-FPM (CWD ≠ application root). Validate the
		// result before trusting it; if it points at a non-existent file,
		// warn loudly and fall through to the next branch.
		if (defined('CONFIG_DIR'))
		{
			$config_dir = CONFIG_DIR;

			// Guard against empty or non-string values — defensive against
			// future WackoWiki changes that might accidentally unset the
			// constant or assign it a non-string.
			if (!is_string($config_dir) || $config_dir === '')
			{
				ErrorReporter::warning($this,
					'WackoWikiAdapter: CONFIG_DIR defined but empty or non-string',
					[
						'actual_type' => get_debug_type($config_dir),
						'hint'        => 'WackoWiki\'s CONFIG_DIR constant must be a '
						. 'non-empty string. Either fix the constant definition or '
						. 'define BB_CONFIG_FILE in your bootstrap.',
					],
					'bb_wacko_config_dir_empty'
					);
			}
			else
			{
				$candidate = $config_dir . '/bb_config.php';

				if (file_exists($candidate))
				{
					return $candidate;
				}

				// CONFIG_DIR is defined but points at the wrong place.
				// This is the most common production failure mode —
				// WackoWiki sets CONFIG_DIR = 'config' (relative), PHP-FPM's
				// CWD is the docroot, and 'config/bb_config.php' doesn't
				// exist there. Warn loudly so operators can fix it.
				ErrorReporter::warning($this,
					'WackoWikiAdapter: CONFIG_DIR defined but bb_config.php not found at '
					. $candidate,
					[
						'config_dir'    => $config_dir,
						'expected_path' => $candidate,
						'cwd'           => getcwd() ?: '(unknown)',
						'hint'          => 'WackoWiki\'s CONFIG_DIR constant is set to a '
						. 'relative path that does not resolve from PHP-FPM\'s CWD. '
						. 'Define BB_CONFIG_FILE in your bootstrap with the absolute '
						. 'path, e.g.: '
						. '`define(\'BB_CONFIG_FILE\', __DIR__ . \'/config/bb_config.php\');`',
					],
					'bb_wacko_config_dir_unresolved'
					);
				// Fall through — let subsequent branches try.
			}
		}

		// === 3. CWD-relative 'config/bb_config.php' ===
		//
		// Legacy fallback. Works for CLI tools and test harnesses run
		// from the application root; ambiguous under PHP-FPM. Log a
		// one-shot warning when this branch is the one that succeeds,
		// so operators know to set the explicit override for cleaner
		// resolution.
		$cwd_candidate = 'config/bb_config.php';
		if (file_exists($cwd_candidate))
		{
			ErrorReporter::warning($this,
				'WackoWikiAdapter: resolving bb_config.php via CWD-relative path; '
				. 'production deployments should define BB_CONFIG_FILE',
				[
					'resolved_path' => realpath($cwd_candidate) ?: $cwd_candidate,
					'cwd'           => getcwd() ?: '(unknown)',
					'hint'          => 'Add `define(\'BB_CONFIG_FILE\', __DIR__ . '
					. '\'/config/bb_config.php\');` to your bootstrap before '
					. 'BadBehaviour boots. This bypasses the fragile CWD-relative '
					. 'fallback.',
				],
				'bb_wacko_config_cwd_relative'
				);
			return $cwd_candidate;
		}

		// === Resolution failed ===
		//
		// None of the three branches succeeded. Caller (get_settings)
		// will fall through to safe-mode. ErrorReporter::warning() calls
		// above already recorded WHY each branch failed, so the operator
		// has the diagnostic context they need.
		return null;
	}

	/**
	 * Safe-mode settings for WackoWiki.
	 *
	 * Returns the shared safe-mode baseline with the WackoWiki-specific
	 * log_table (prefixed by the wiki's table prefix).
	 */
	/**
	 * @return array<string, mixed>
	 */
	private function safe_mode_settings(): array
	{
		$prefix = $this->db->table_prefix;
		return SafeMode::settings($prefix . 'bad_behaviour');
	}

	// =========================================================================
	// WHITELIST
	// =========================================================================

	public function get_whitelist(): array
	{
		$file = defined('CONFIG_DIR') ? CONFIG_DIR . '/bb_whitelist.conf' : 'config/bb_whitelist.conf';

		if (!file_exists($file))
		{
			return Whitelist::empty();
		}

		// Whitelist stays INI (flat, simple, human-editable)
		$whitelist = Whitelist::from_ini_file($file);

		if ($whitelist === Whitelist::empty())
		{
			ErrorReporter::warning($this, 'BadBehaviour whitelist parse error', [
				'path' => $file,
				'hint' => 'Check bb_whitelist.conf for syntax errors',
			], 'bb_whitelist_parse');
		}

		return $whitelist;
	}

	/**
	 * Inject the Configuration object as the single source of truth.
	 *
	 * Called by BadBehaviour's bootstrap after Configuration::from_array().
	 * Once set, get_settings() returns the Configuration's array form
	 * instead of re-loading from disk.
	 */
	public function set_configuration(\BadBehaviour\Configuration $config): void
	{
		$this->configuration = $config;
		$this->config_loaded = true;
		$this->safe_mode = false;
	}

	// =========================================================================
	// EMAIL / PATHS
	// =========================================================================

	public function get_email(): string
	{
		try
		{
			return $this->db->abuse_email;
		}
		catch (\Throwable $e)
		{
			return 'admin@example.com';
		}
	}

	public function get_relative_path(): string
	{
		return '/';
	}

	// =========================================================================
	// DATABASE / LOGGING
	// =========================================================================

	/**
	 * Whether the wiki stores its data in PostgreSQL.
	 */
	public function is_postgresql(): bool
	{
		return in_array(strtolower($this->db->db_driver), ['pgsql', 'postgres', 'postgresql'], true);
	}

	/**
	 * Quote the name of a table or a column.
	 *
	 * Names originate in the schema or in a fixed allowlist, never in user
	 * input. Rejecting every other character also keeps a configured prefix
	 * from becoming SQL.
	 */
	public function quote_identifier(string $identifier): string
	{
		if (!preg_match('/^[a-zA-Z0-9_]+$/', $identifier))
		{
			throw new \InvalidArgumentException('Invalid SQL identifier: ' . $identifier);
		}

		return $this->is_postgresql()
			? '"' . $identifier . '"'
			: '`' . $identifier . '`';
	}

	/**
	 * Build the SQL that discovers the log table.
	 */
	public function build_table_discovery_sql(string $table_name): string
	{
		if ($this->is_postgresql())
		{
			$this->quote_identifier($table_name);

			return 'SELECT to_regclass(' . $this->db->q($table_name) . ') AS name';
		}

		if ($this->db->is_sqlite)
		{
			return "SELECT name FROM sqlite_master WHERE type = 'table' AND name = " . $this->db->q($table_name);
		}

		return 'SHOW TABLES LIKE ' . $this->db->q($table_name);
	}

	/**
	 * Whether the log table exists.
	 */
	public function table_exists(string $table_name): bool
	{
		$row = $this->db->load_single($this->build_table_discovery_sql($table_name));

		if ($this->is_postgresql())
		{
			// to_regclass() always answers with a row; a missing table has a
			// null value in that row.
			return ($row['name'] ?? null) !== null;
		}

		return $row !== null;
	}

	/**
	 * Build the statement for an explicit, manual purge of the whole log.
	 */
	public function build_purge_sql(string $table_name): string
	{
		$table = $this->quote_identifier($table_name);

		if ($this->db->is_sqlite)
		{
			return 'DELETE FROM ' . $table;
		}

		return 'TRUNCATE TABLE ' . $table;
	}

	/**
	 * Empty the whole log at the explicit request of the administrator.
	 *
	 * Unlike retention, a manual purge also removes checked rows.
	 */
	public function purge_log(string $table_name): bool
	{
		try
		{
			return $this->execute($this->build_purge_sql($table_name)) !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'purge_log failed', [
				'table' => $table_name,
				'error' => $e->getMessage(),
			], 'purge_log_failure');

			return false;
		}
	}

	public function get_table_schema(string $table_name): array
	{
		if ($this->is_postgresql())
		{
			$table = $this->quote_identifier($table_name);
			$index = fn(string $suffix): string => $this->quote_identifier('idx_' . $table_name . '_' . $suffix);

			return [
				'CREATE TABLE IF NOT EXISTS ' . $table . ' (
					"log_id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
					"ip" VARCHAR(45) NOT NULL DEFAULT \'\',
					"host" VARCHAR(253) NOT NULL DEFAULT \'\',
					"date" TIMESTAMP WITHOUT TIME ZONE NOT NULL,
					"request_method" VARCHAR(8) NOT NULL DEFAULT \'\',
					"request_uri" VARCHAR(2048) NOT NULL DEFAULT \'\',
					"request_uri_hash" CHAR(16) NOT NULL DEFAULT \'\',
					"server_protocol" VARCHAR(12) NOT NULL DEFAULT \'\',
					"http_headers" TEXT NOT NULL,
					"user_agent" TEXT NULL,
					"user_agent_hash" CHAR(16) NOT NULL DEFAULT \'\',
					"request_entity" TEXT DEFAULT NULL,
					"status_code" VARCHAR(32) NOT NULL DEFAULT \'\',
					"status_message" VARCHAR(255),
					"support_key" VARCHAR(64),
					"bot_category" VARCHAR(32),
					"bot_verified" SMALLINT DEFAULT 0,
					"ja3" CHAR(32),
					"asn" VARCHAR(32),
					"country" CHAR(2),
					"request_time_ms" BIGINT,
					"enforcement_action" VARCHAR(16) NOT NULL DEFAULT \'enforced\',
					"original_code" VARCHAR(50) DEFAULT NULL,
					"resolved_at" TIMESTAMP WITHOUT TIME ZONE NULL DEFAULT NULL,
					"check" SMALLINT NOT NULL DEFAULT 0
				)',
				'CREATE INDEX IF NOT EXISTS ' . $index('ip') . ' ON ' . $table . ' ("ip")',
				'CREATE INDEX IF NOT EXISTS ' . $index('status') . ' ON ' . $table . ' ("status_code")',
				'CREATE INDEX IF NOT EXISTS ' . $index('date') . ' ON ' . $table . ' ("date")',
				'CREATE INDEX IF NOT EXISTS ' . $index('bot') . ' ON ' . $table . ' ("bot_category", "bot_verified")',
				'CREATE INDEX IF NOT EXISTS ' . $index('ua_hash') . ' ON ' . $table . ' ("user_agent_hash")',
				'CREATE INDEX IF NOT EXISTS ' . $index('uri_hash') . ' ON ' . $table . ' ("request_uri_hash")',
				'CREATE INDEX IF NOT EXISTS ' . $index('method') . ' ON ' . $table . ' ("request_method")',
				'CREATE INDEX IF NOT EXISTS ' . $index('enforcement') . ' ON ' . $table . ' ("enforcement_action", "date")',
				'CREATE INDEX IF NOT EXISTS ' . $index('check') . ' ON ' . $table . ' ("check")',
			];
		}

		$name = $table_name;
		$sqlite = $this->db->is_sqlite;

		if ($sqlite)
		{
			return [
				// BB 3.0 schema — see docs/CONFIGURATION.md for the full rationale.
				// Notable changes vs the 3.0 pre-release:
				//   * host:            VARCHAR(2083) → VARCHAR(253)   [RFC 1035 max hostname]
				//   * *_hash columns:   CHAR(40) SHA-1 → CHAR(16) half-SHA-256 [admin grouping only]
				//   * status_code:     VARCHAR(50) → VARCHAR(32)       [longest enum value = 26 chars]
				//   * status_message:  TEXT → VARCHAR(255)             [dynamic context, capped]
				//   * h2_hash:         DROPPED                        [was empty in 99% of rows]
				//   * header_order_hash: DROPPED                       [was empty in 99% of rows]
				//   * ip:              VARCHAR(45) KEPT                [human-readable, admin-facing]
				"CREATE TABLE IF NOT EXISTS \"{$name}\" (
					\"log_id\" INTEGER PRIMARY KEY AUTOINCREMENT,
					\"ip\" VARCHAR(45) NOT NULL DEFAULT '',
					\"host\" VARCHAR(253) NOT NULL DEFAULT '',
					\"date\" DATETIME NULL,
					\"request_method\" VARCHAR(8) NOT NULL DEFAULT '',
					\"request_uri\" VARCHAR(2048) NOT NULL DEFAULT '',
					\"request_uri_hash\" CHAR(16) NOT NULL DEFAULT '',
					\"server_protocol\" VARCHAR(12) NOT NULL DEFAULT '',
					\"http_headers\" TEXT NOT NULL,
					\"user_agent\" TEXT NULL,
					\"user_agent_hash\" CHAR(16) NOT NULL DEFAULT '',
					\"request_entity\" TEXT DEFAULT NULL,
					\"status_code\" VARCHAR(32) NOT NULL DEFAULT '',
					\"status_message\" VARCHAR(255),
					\"support_key\" VARCHAR(64),
					\"bot_category\" VARCHAR(32),
					\"bot_verified\" BOOLEAN DEFAULT 0,
					\"ja3\" CHAR(32),
					\"asn\" VARCHAR(32),
					\"country\" CHAR(2),
					\"request_time_ms\" INTEGER UNSIGNED,
					\"enforcement_action\" VARCHAR(16) NOT NULL DEFAULT 'enforced',
					\"original_code\" VARCHAR(50) DEFAULT NULL,
					\"resolved_at\" DATETIME NULL DEFAULT NULL,
					\"check\" TINYINT(1) NOT NULL DEFAULT 0
				);",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_ip\" ON \"{$name}\" (\"ip\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_status\" ON \"{$name}\" (\"status_code\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_date\" ON \"{$name}\" (\"date\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_bot\" ON \"{$name}\" (\"bot_category\", \"bot_verified\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_ua_hash\" ON \"{$name}\" (\"user_agent_hash\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_uri_hash\" ON \"{$name}\" (\"request_uri_hash\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_method\" ON \"{$name}\" (\"request_method\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_enforcement\" ON \"{$name}\" (\"enforcement_action\", \"date\");",
				"CREATE INDEX IF NOT EXISTS \"idx_{$name}_check\" ON \"{$name}\" (\"check\");",
				];
		}
		else
		{
			return [
				// BB 3.0 schema — see docs/CONFIGURATION.md for the full rationale.
				// Notable changes vs the 3.0 pre-release:
				//   * host:             VARCHAR(2083) → VARCHAR(253)  [RFC 1035 max hostname]
				//   * *_hash columns:   CHAR(40) SHA-1 → CHAR(16) half-SHA-256 [admin grouping only]
				//   * status_code:      VARCHAR(50) → VARCHAR(32)      [longest enum value = 26 chars]
				//   * status_message:   TEXT → VARCHAR(255)            [dynamic context, capped]
				//   * h2_hash:          DROPPED                       [was empty in 99% of rows]
				//   * header_order_hash: DROPPED                       [was empty in 99% of rows]
				//   * ip:               VARCHAR(45) KEPT               [human-readable, admin-facing]
				//   * http_headers:     TEXT → MEDIUMTEXT              [up to 16MB; was capped at 64KB]
				//   * request_entity:   TEXT → MEDIUMTEXT              [same]
				"CREATE TABLE IF NOT EXISTS `$name` (
					`log_id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
					`ip` VARCHAR(45) NOT NULL DEFAULT '',
					`host` VARCHAR(253) NOT NULL DEFAULT '',
					`date` DATETIME NOT NULL,
					`request_method` VARCHAR(8) NOT NULL DEFAULT '',
					`request_uri` VARCHAR(2048) NOT NULL DEFAULT '',
					`request_uri_hash` CHAR(16) NOT NULL DEFAULT '',
					`server_protocol` VARCHAR(12) NOT NULL DEFAULT '',
					`http_headers` MEDIUMTEXT NOT NULL,
					`user_agent` TEXT,
					`user_agent_hash` CHAR(16) NOT NULL DEFAULT '',
					`request_entity` MEDIUMTEXT DEFAULT NULL,
					`status_code` VARCHAR(32) NOT NULL DEFAULT '',
					`status_message` VARCHAR(255),
					`support_key` VARCHAR(64),
					`bot_category` VARCHAR(32),
					`bot_verified` BOOLEAN DEFAULT 0,
					`ja3` CHAR(32),
					`asn` VARCHAR(32),
					`country` CHAR(2),
					`request_time_ms` INT UNSIGNED,
					`enforcement_action` VARCHAR(16) NOT NULL DEFAULT 'enforced',
					`original_code` VARCHAR(50) NULL,
					`resolved_at` DATETIME NULL DEFAULT NULL,
					`check` TINYINT(1) NOT NULL DEFAULT 0,
				PRIMARY KEY (`log_id`),
				KEY `idx_ip` (`ip`),
				KEY `idx_status` (`status_code`),
				KEY `idx_date` (`date`),
				KEY `idx_bot` (`bot_category`, `bot_verified`),
				KEY `idx_user_agent_hash` (`user_agent_hash`),
				KEY `idx_request_uri_hash` (`request_uri_hash`),
				KEY `idx_request_method` (`request_method`),
				KEY `idx_enforcement` (`enforcement_action`, `date`),
				KEY `idx_check` (`check`)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
			];
		}
	}

	public function probe_log_table(string $table_name): array
	{
		if ($this->is_postgresql())
		{
			try
			{
				$table = $this->quote_identifier($table_name);
				$row = $this->db->load_single(
					'SELECT MAX("date") AS newest, COUNT(*) AS total FROM ' . $table
				) ?? [];

				return [
					'newest' => $row['newest'] ?? null,
					'total' => (int) ($row['total'] ?? 0),
					'error' => null,
				];
			}
			catch (\Throwable $e)
			{
				return ['newest' => null, 'total' => 0, 'error' => $e->getMessage()];
			}
		}

		$safe = preg_replace('/[^a-zA-Z0-9_]/', '', $table_name);
		if ($safe === '' || $safe === null)
		{
			return ['newest' => null, 'total' => 0, 'error' => 'invalid_table_name'];
		}

		try
		{
			$result = $this->db->ll_query("SELECT MAX(`date`) AS newest, COUNT(*) AS total FROM `{$safe}`");
			if (!$result)
			{
				return ['newest' => null, 'total' => 0, 'error' => null];
			}
			$row = $this->db->fetch_assoc($result) ?: ['newest' => null, 'total' => 0];
			return [
				'newest' => $row['newest'] ?? null,
				'total'  => (int)($row['total'] ?? 0),
				'error'  => null,
			];
		}
		catch (\Throwable $e)
		{
			return [
				'newest' => null,
				'total'  => 0,
				'error'  => $e->getMessage(),
			];
		}
	}

	/**
	 * Set the `check` flag on a single log row.
	 *
	 * Used by the admin UI to mark records the operator wants to keep an eye on
	 * (typical use case: false positives to investigate later, entries to share
	 * with a colleague, suspicious patterns to whitelist before autodelete kicks
	 * in). Checked rows are exempt from automatic log retention cleanup — the
	 * retention service MUST include `AND check = 0` in its DELETE WHERE clause
	 * (see get_log_retention() JSDoc for the full contract).
	 *
	 * Idempotent: setting an already-checked row to true is a no-op (returns
	 * true). Setting to false clears the flag regardless of prior state.
	 *
	 * Validation:
	 *   - log_id must be > 0 (defensive against bad dispatch)
	 *   - table name comes from get_settings()['log_table'], sanitized via
	 *     preg_replace to disallow anything but [a-zA-Z0-9_]
	 *
	 * @param int  $log_id  Primary key from the log table.
	 * @param bool $checked New value for the `check` column.
	 * @return bool         true on success, false on DB failure (already logged).
	 */
	public function set_log_check(int $log_id, bool $checked): bool
	{
		if ($this->is_postgresql())
		{
			if ($log_id <= 0)
			{
				return false;
			}

			$table = $this->resolve_log_table();

			if ($table === null)
			{
				return false;
			}

			$sql = 'UPDATE ' . $this->quote_identifier($table)
				. ' SET "check" = ' . (int) $checked
				. ' WHERE "log_id" = ' . $log_id;

			return $this->run_bool($sql, 'set_log_check_failure');
		}

		// === Validate inputs ===
		if ($log_id <= 0)
		{
			return false;
		}

		// Resolve + sanitize table name from current settings. Falls back to the
		// adapter's default if settings haven't loaded (e.g. early bootstrap).
		$settings = $this->get_settings();
		$table = $settings['log_table'] ?? (($this->db->table_prefix) . 'bad_behaviour');

		$safe = preg_replace('/[^a-zA-Z0-9_]/', '', $table);
		if ($safe === '' || $safe === null)
		{
			return false;
		}

		$val = $checked ? 1 : 0;
		// Note: `check` is a reserved word in MySQL 8+ in some contexts, but is
		// perfectly valid as a column identifier when backtick-quoted. Both
		// drivers handle this without issue.
		$sql = "UPDATE `{$safe}` SET `check` = {$val} WHERE `log_id` = " . (int)$log_id;

		try
		{
			$result = $this->db->ll_query($sql);
			return $result !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'set_log_check failed', [
				'log_id'  => $log_id,
				'checked' => $checked,
				'table'   => $safe,
				'error'   => $e->getMessage(),
			], 'set_log_check_failure');
			return false;
		}
	}

	/**
	 * Bulk-set the `check` flag on multiple log rows in one query.
	 *
	 * Single UPDATE ... WHERE log_id IN (...) instead of N round trips.
	 * Returns bool (success/failure) rather than affected_rows() because
	 * different DB drivers report affected_rows() inconsistently after
	 * UPDATE — the caller uses count($ids) for the user-facing count.
	 *
	 * @param int[] $log_ids
	 * @param bool  $checked
	 * @return bool  true if the UPDATE executed successfully.
	 */
	public function set_log_check_bulk(array $log_ids, bool $checked): bool
	{
		if ($this->is_postgresql())
		{
			$ids = $this->sanitize_log_ids($log_ids);
			$table = $this->resolve_log_table();

			if ($ids === [] || $table === null)
			{
				return false;
			}

			$sql = 'UPDATE ' . $this->quote_identifier($table)
				. ' SET "check" = ' . (int) $checked
				. ' WHERE "log_id" IN (' . implode(',', $ids) . ')';

			return $this->run_bool($sql, 'set_log_check_bulk_failure');
		}

		$ids = $this->sanitize_log_ids($log_ids);
		if (empty($ids))
		{
			return false;
		}

		$table = $this->resolve_log_table();
		if ($table === null)
		{
			return false;
		}

		$val = $checked ? 1 : 0;
		$id_list = implode(',', $ids);
		$sql = "UPDATE `{$table}` SET `check` = {$val} WHERE `log_id` IN ({$id_list})";

		try
		{
			$result = $this->db->ll_query($sql);
			return $result !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'set_log_check_bulk failed', [
				'count'   => count($ids),
				'checked' => $checked,
				'table'   => $table,
				'error'   => $e->getMessage(),
			], 'set_log_check_bulk_failure');
			return false;
		}
	}

	/**
	 * Bulk-delete multiple log rows in one query.
	 *
	 * @param int[] $log_ids
	 * @return bool  true if the DELETE executed successfully.
	 */
	public function delete_log_bulk(array $log_ids): bool
	{
		if ($this->is_postgresql())
		{
			$ids = $this->sanitize_log_ids($log_ids);
			$table = $this->resolve_log_table();

			if ($ids === [] || $table === null)
			{
				return false;
			}

			$sql = 'DELETE FROM ' . $this->quote_identifier($table)
				. ' WHERE "log_id" IN (' . implode(',', $ids) . ')';

			return $this->run_bool($sql, 'delete_log_bulk_failure');
		}

		$ids = $this->sanitize_log_ids($log_ids);
		if (empty($ids))
		{
			return false;
		}

		$table = $this->resolve_log_table();
		if ($table === null)
		{
			return false;
		}

		$id_list = implode(',', $ids);
		$sql = "DELETE FROM `{$table}` WHERE `log_id` IN ({$id_list})";

		try
		{
			$result = $this->db->ll_query($sql);
			return $result !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'delete_log_bulk failed', [
				'count' => count($ids),
				'table' => $table,
				'error' => $e->getMessage(),
			], 'delete_log_bulk_failure');
			return false;
		}
	}

	/**
	 * Bulk-set or clear the `resolved_at` column on multiple log rows.
	 *
	 * Matches per-row semantics:
	 *   - resolve=true  → only updates rows where resolved_at IS NULL
	 *   - resolve=false → unconditionally clears resolved_at
	 *
	 * @param int[] $log_ids
	 * @param bool  $resolved
	 * @return bool
	 */
	public function set_log_resolved_bulk(array $log_ids, bool $resolved): bool
	{
		if ($this->is_postgresql())
		{
			$ids = $this->sanitize_log_ids($log_ids);
			$table = $this->resolve_log_table();

			if ($ids === [] || $table === null)
			{
				return false;
			}

			$sql = 'UPDATE ' . $this->quote_identifier($table) . ' SET "resolved_at" = '
				. ($resolved ? $this->db->q(gmdate('Y-m-d H:i:s')) : 'NULL')
				. ' WHERE "log_id" IN (' . implode(',', $ids) . ')'
				. ($resolved ? ' AND "resolved_at" IS NULL' : '');

			return $this->run_bool($sql, 'set_log_resolved_bulk_failure');
		}

		$ids = $this->sanitize_log_ids($log_ids);
		if (empty($ids))
		{
			return false;
		}

		$table = $this->resolve_log_table();
		if ($table === null)
		{
			return false;
		}

		$id_list = implode(',', $ids);

		if ($resolved)
		{
			$now = $this->db->q(gmdate('Y-m-d H:i:s'));
			$sql = "UPDATE `{$table}` SET `resolved_at` = {$now} "
				 . "WHERE `log_id` IN ({$id_list}) AND `resolved_at` IS NULL";
		}
		else
		{
			$sql = "UPDATE `{$table}` SET `resolved_at` = NULL "
				 . "WHERE `log_id` IN ({$id_list})";
		}

		try
		{
			$result = $this->db->ll_query($sql);
			return $result !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'set_log_resolved_bulk failed', [
				'count'    => count($ids),
				'resolved' => $resolved,
				'table'    => $table,
				'error'    => $e->getMessage(),
			], 'set_log_resolved_bulk_failure');
			return false;
		}
	}

	/**
	 * Bulk-whitelist IPs found in the selected log rows.
	 *
	 * Reads DISTINCT IPs from the rows in one query, appends any new ones
	 * to the existing whitelist, writes the INI file. Returns the count of
	 * NEW IPs added (existing IPs don't count).
	 *
	 * @param int[] $log_ids
	 * @return int  Number of NEW IPs added.
	 */
	public function whitelist_ips_from_logs_bulk(array $log_ids): int
	{
		if ($this->is_postgresql())
		{
			$ids = $this->sanitize_log_ids($log_ids);
			$table = $this->resolve_log_table();

			if ($ids === [] || $table === null)
			{
				return 0;
			}

			try
			{
				$rows = $this->db->load_all(
					'SELECT DISTINCT "ip" FROM ' . $this->quote_identifier($table)
					. ' WHERE "log_id" IN (' . implode(',', $ids) . ')',
					true
				);
			}
			catch (\Throwable $e)
			{
				ErrorReporter::error($this, 'whitelist_ips_from_logs_bulk: SELECT failed', [
					'error' => $e->getMessage(),
				], 'whitelist_bulk_select_failure');

				return 0;
			}

			$existing = $this->get_whitelist();
			$new_ips = $existing['ip'];
			$added = 0;

			foreach ($rows as $row)
			{
				$ip = $row['ip'] ?? '';

				if (is_string($ip) && $ip !== '' && !in_array($ip, $new_ips, true))
				{
					$new_ips[] = $ip;
					$added++;
				}
			}

			if ($added === 0)
			{
				return 0;
			}

			$file = defined('CONFIG_DIR') ? CONFIG_DIR . '/bb_whitelist.conf' : 'config/bb_whitelist.conf';
			$content = $this->build_whitelist_ini($existing, $new_ips);

			if (@file_put_contents($file, $content) === false)
			{
				ErrorReporter::error($this, 'whitelist_ips_from_logs_bulk: write failed', [
					'file' => $file,
					'added' => $added,
				], 'whitelist_bulk_write_failure');

				return 0;
			}

			return $added;
		}

		$ids = $this->sanitize_log_ids($log_ids);
		if (empty($ids))
		{
			return 0;
		}

		$table = $this->resolve_log_table();
		if ($table === null)
		{
			return 0;
		}

		$id_list = implode(',', $ids);

		$sql = "SELECT DISTINCT `ip` FROM `{$table}` WHERE `log_id` IN ({$id_list})";

		try
		{
			$rows = $this->db->load_all($sql, true);
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'whitelist_ips_from_logs_bulk: SELECT failed', [
				'count' => count($ids),
				'error' => $e->getMessage(),
			], 'whitelist_bulk_select_failure');
			return 0;
		}

		$existing = $this->get_whitelist();
		$current_ips = $existing['ip'] ?? [];

		$new_ips = $current_ips;
		$added = 0;

		foreach ($rows as $row)
		{
			$ip = $row['ip'] ?? '';
			if ($ip !== '' && !in_array($ip, $new_ips, true))
			{
				$new_ips[] = $ip;
				$added++;
			}
		}

		if ($added === 0)
		{
			return 0;
		}

		$file = defined('CONFIG_DIR') ? CONFIG_DIR . '/bb_whitelist.conf' : 'config/bb_whitelist.conf';
		$content = $this->build_whitelist_ini($existing, $new_ips);

		$bytes = @file_put_contents($file, $content);
		if ($bytes === false)
		{
			ErrorReporter::error($this, 'whitelist_ips_from_logs_bulk: write failed', [
				'file'  => $file,
				'added' => $added,
			], 'whitelist_bulk_write_failure');
			return 0;
		}

		return $added;
	}

	/**
	 * Sanitize an array of log_ids: cast to int, drop non-positive, dedupe, cap.
	 *
	 * The cap at 1000 prevents runaway IN-lists. mark_all currently selects at
	 * most one page (100 rows default), so 1000 is generous headroom.
	 *
	 * @param array<int|string> $log_ids
	 * @return list<int>
	 */
	private function sanitize_log_ids(array $log_ids): array
	{
		$clean = [];
		foreach ($log_ids as $id)
		{
			$i = (int)$id;
			if ($i > 0)
			{
				$clean[$i] = true;
			}
		}
		$ids = array_keys($clean);
		sort($ids, SORT_NUMERIC);

		if (count($ids) > 1000)
		{
			$ids = array_slice($ids, 0, 1000);
		}

		return $ids;
	}

	/**
	 * Serialize the whitelist with unique keys so parse_ini_file keeps every
	 * value when the file is read again before the next bulk update.
	 *
	 * @param array<string, list<string>> $existing
	 * @param list<string> $new_ips
	 */
	private function build_whitelist_ini(array $existing, array $new_ips): string
	{
		$content = '';

		foreach (['useragent', 'url', 'asn', 'country', 'ip'] as $section)
		{
			$values = $section === 'ip' ? $new_ips : ($existing[$section] ?? []);

			if ($values === [])
			{
				continue;
			}

			$content .= '[' . $section . "]\n";

			foreach (array_values($values) as $index => $value)
			{
				$content .= 'entry' . ($index + 1) . ' = "' . $this->escape_ini($value) . "\"\n";
			}

			$content .= "\n";
		}

		return $content;
	}

	/**
	 * Quote one value of the INI whitelist.
	 */
	private function escape_ini(mixed $value): string
	{
		return str_replace(['\\', '"'], ['\\\\', '\\"'], (string) $value);
	}

	/**
	 * Resolve the log table name from settings + sanitize.
	 *
	 * @return string|null
	 */
	private function resolve_log_table(): ?string
	{
		$settings = $this->get_settings();
		$configured = $settings['log_table'] ?? null;
		$table = is_string($configured) && $configured !== ''
			? $configured
			: ($this->db->table_prefix . 'bad_behaviour');

		if ($this->is_postgresql())
		{
			return preg_match('/^[a-zA-Z0-9_]+$/', $table) ? $table : null;
		}

		$safe = preg_replace('/[^a-zA-Z0-9_]/', '', $table);
		return ($safe === '' || $safe === null) ? null : $safe;
	}

	/**
	 * Build the INSERT of one request without reading the clock or DNS.
	 *
	 * The deterministic seam is used by log_request() and by the unit tests.
	 */
	public function build_log_insert_sql(
		string $table_name,
		RequestPackage $package,
		Result $result,
		string $host,
		string $date
		): string
	{
		$table = $this->quote_identifier($table_name);
		$q = fn(?string $value): string => $this->db->q($value ?? '');

		$headers = $package->request_method . ' ' . $package->request_uri . ' ' . $package->server_protocol . "\n";

		foreach ($package->headers_mixed as $name => $value)
		{
			$headers .= $name . ': ' . $value . "\n";
		}

		$request_entity = '';

		if (in_array($package->request_method, ['POST', 'PUT', 'PATCH'], true))
		{
			foreach ($package->request_entity as $name => $value)
			{
				$request_entity .= $name . ': ' . (is_scalar($value) ? (string) $value : 'Array') . "\n";
			}
		}

		$columns = [
			'ip', 'host', 'date', 'request_method', 'request_uri', 'request_uri_hash',
			'server_protocol', 'http_headers', 'user_agent', 'user_agent_hash',
			'request_entity', 'status_code', 'status_message', 'support_key',
			'bot_category', 'bot_verified', 'ja3', 'asn', 'country', 'request_time_ms',
			'enforcement_action', 'original_code',
		];
		$quoted_columns = array_map(fn(string $column): string => $this->quote_identifier($column), $columns);
		$values = [
			$q($package->ip),
			$q($host),
			$q($date),
			$q($package->request_method),
			$q($package->request_uri),
			$q(substr(hash('sha256', $package->request_uri), 0, 16)),
			$q($package->server_protocol),
			$q($headers),
			$q($package->user_agent),
			$q(substr(hash('sha256', $package->user_agent), 0, 16)),
			$q($request_entity),
			$q($result->code->value),
			$q($result->message),
			$q($result->support_key ?? ''),
			$q((string) ($result->metadata['bot_category'] ?? '')),
			(string) (int) !empty($result->metadata['bot_verified']),
			$q($package->ja3 ?? ''),
			$q($package->asn ?? ''),
			$q($package->country ?? ''),
			(string) (int) ($package->request_time * 1000),
			$q($result->enforcement->value),
			$q((string) ($result->metadata['original_code'] ?? '')),
		];

		return 'INSERT INTO ' . $table . ' (' . implode(', ', $quoted_columns) . ') '
			. 'VALUES (' . implode(', ', $values) . ')';
	}

	/**
	 * Resolve the host name of an address.
	 *
	 * A test can replace this seam; build_log_insert_sql() needs no DNS at all.
	 */
	protected function resolve_host(string $ip): string
	{
		$host = @gethostbyaddr($ip);

		return is_string($host) && $host !== '' ? $host : $ip;
	}

	public function log_request(RequestPackage $package, Result $result): void
	{
		if ($this->is_postgresql())
		{
			try
			{
				$settings = $this->get_settings();

				if (empty($settings['logging']))
				{
					return;
				}

				$table = $this->resolve_log_table();

				if ($table === null)
				{
					return;
				}

				$sql = $this->build_log_insert_sql(
					$table,
					$package,
					$result,
					$this->resolve_host($package->ip),
					gmdate('Y-m-d H:i:s')
				);
				$this->execute($sql);
			}
			catch (\Throwable $e)
			{
				// Logging must never prevent the request of the visitor.
				ErrorReporter::error($this, 'log_request failed', [
					'error' => $e->getMessage(),
					'exception_class' => $e::class,
				], 'log_request_failure');
			}

			return;
		}

		// CRITICAL: never let logging failures crash the request.
		// Wrap the entire body in try/catch so the response always succeeds.
		try
		{
			$settings = $this->get_settings();
			if (empty($settings['logging']))
			{
				return;
			}

			$table = $settings['log_table'] ?? (($this->db->table_prefix) . 'bad_behaviour');

			$q = $this->db->q(...);

			$ip       = $q($package->ip);
			$host     = $q(@gethostbyaddr($package->ip) ?: $package->ip);
			$date     = $q(gmdate('Y-m-d H:i:s'));
			$method   = $q($package->request_method);
			$uri      = $q($package->request_uri);
			// BB 3.0: hash shortened to 16 hex chars (half of SHA-256). Used only for
			// grouping/filtering in the admin UI — not a cryptographic identifier.
			// Collisions at 100k rows: ~0.0003% per row pair; acceptable for that use.
			$uri_hash = $q(substr(hash('sha256', $package->request_uri), 0, 16));
			$protocol = $q($package->server_protocol);
			$ua       = $q($package->user_agent);
			$ua_hash  = $q(substr(hash('sha256', $package->user_agent), 0, 16));

			// Build raw headers string WITHOUT individual quoting
			$headers = "$method $uri $protocol\n";
			foreach ($package->headers_mixed as $h => $v)
			{
				$headers .= "$h: $v\n";
			}
			$headers = $q($headers);

			$request_entity = '';
			if (in_array($method, ['POST', 'PUT', 'PATCH'], true))
			{
				foreach ($package->request_entity as $k => $v)
				{
					$request_entity .= "$k: $v\n";
				}
			}
			$request_entity = $q($request_entity);

			$status_key = $result->code->value;
			$status_message = $q($result->message);
			$support_key = $q($result->support_key ?? '');
			$bot_category = $q($result->metadata['bot_category'] ?? '');
			$bot_verified = ($result->metadata['bot_verified'] ?? false) ? 1 : 0;
			$ja3 = $q($package->ja3 ?? '');
			// h2_hash and header_order_hash dropped — see schema comment.
			$asn = $q($package->asn ?? '');
			$country = $q($package->country ?? '');
			$time_ms = (int)($package->request_time * 1000);
			$enforcement = $q($result->enforcement->value);
			$original_code = $q($result->metadata['original_code'] ?? '');

			$sql = "INSERT INTO `$table`
				(`ip`,`host`,`date`,`request_method`,`request_uri`,`request_uri_hash`,`server_protocol`,
				 `http_headers`,`user_agent`,`user_agent_hash`,`request_entity`,`status_code`,`status_message`,
				 `support_key`,`bot_category`,`bot_verified`,`ja3`,`asn`,`country`,`request_time_ms`,
				 `enforcement_action`,`original_code`)
				VALUES ($ip,$host,$date,$method,$uri,$uri_hash,$protocol,$headers,$ua,$ua_hash,$request_entity,
				        '$status_key',$status_message,$support_key,$bot_category,$bot_verified,$ja3,$asn,$country,$time_ms,
				        $enforcement,$original_code)";

			$this->db->ll_query($sql);
		}
		catch (\Throwable $e)
		{
			// Never propagate — logging must not crash the user's response.
			ErrorReporter::error($this, 'log_request failed', [
				'error' => $e->getMessage(),
				'exception_class' => get_class($e),
				'hint' => 'Check DB connectivity and log table schema',
			], 'log_request_failure');
		}
	}

	public function query(string $sql): bool
	{
		try
		{
			return $this->execute($sql) !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'BadBehaviour query failed', [
				'sql_preview' => substr($sql, 0, 200),
				'error' => $e->getMessage(),
			], 'query_failure');
			return false;
		}
	}

	/**
	 * Execute and remember a result for affected_rows().
	 */
	private function execute(string $sql): mixed
	{
		$this->last_result = $this->db->ll_query($sql);

		return $this->last_result;
	}

	/**
	 * Run a statement whose answer is only success or failure.
	 */
	private function run_bool(string $sql, string $error_key): bool
	{
		try
		{
			return $this->execute($sql) !== false;
		}
		catch (\Throwable $e)
		{
			ErrorReporter::error($this, 'BadBehaviour database statement failed', [
				'error' => $e->getMessage(),
			], $error_key);

			return false;
		}
	}

	public function build_log_retention_delete_sql(
		string $log_table,
		int $cutoff,
		string $mode,
		int $chunk_size,
		int $max_rows
		): ?string
	{
		if ($this->is_postgresql())
		{
			$table = $this->quote_identifier($log_table);

			if ($mode === 'rows')
			{
				// PostgreSQL has no DELETE ... ORDER BY ... LIMIT. Select the
				// primary keys of the oldest unchecked rows in a subquery instead.
				return 'DELETE FROM ' . $table . ' WHERE "log_id" IN ('
					. 'SELECT "log_id" FROM ' . $table
					. ' WHERE "check" = 0 ORDER BY "date" ASC, "log_id" ASC LIMIT ' . max(0, $chunk_size)
					. ')';
			}

			return 'DELETE FROM ' . $table
				. ' WHERE "date" < ' . $this->db->q(gmdate('Y-m-d H:i:s', $cutoff))
				. ' AND "check" = 0';
		}

		if ($mode === 'rows')
		{
			// Keep newest N rows; delete the rest.
			//
			// SQLite supports `DELETE ... ORDER BY ... LIMIT N` natively.
			// MySQL also accepts it for single-table DELETE. The PostgreSQL
			// branch above uses a primary-key subquery instead.
			//
			// The `check = 0` clause preserves operator-pinned rows
			// (the retention contract from the JSDoc — see set_log_check()).
			return sprintf(
				'DELETE FROM `%s` WHERE `check` = 0 ORDER BY `date` ASC LIMIT %d',
				$log_table,
				$chunk_size
			);
		}

		// 'age' mode: rows older than the cutoff.
		//
		// Both WackoWiki dialects store `date` as DATETIME
		// (MySQL: 'YYYY-MM-DD HH:MM:SS', SQLite TEXT-as-DATETIME).
		//
		// log_request() writes via gmdate('Y-m-d H:i:s') — UTC, fixed-width,
		// zero-padded. String comparison on this format gives correct
		// chronological order (RFC 3339 / ISO 8601 lexical order ≡ chronological).
		//
		// Format the cutoff the same way so the comparison is apples-to-apples.
		$cutoff_str = gmdate('Y-m-d H:i:s', $cutoff);

		return sprintf(
			"DELETE FROM `%s` WHERE `date` < '%s' AND `check` = 0",
			$log_table,
			$cutoff_str
		);
	}

	// =========================================================================
	// CACHE (CacheInterface) — File-based
	// =========================================================================

	private function cache_file(string $key): string
	{
		return $this->cache_dir . md5($key) . '.json';
	}

	/**
	 * Read and decode a JSON cache file.
	 *
	 * @return array<mixed>|null Null when the file is missing, unreadable or malformed.
	 */
	private function read_json_file(string $file): ?array
	{
		$raw = @file_get_contents($file);
		if (!is_string($raw) || $raw === '')
		{
			return null;
		}

		$decoded = json_decode($raw, true);

		return is_array($decoded) ? $decoded : null;
	}

	public function get(string $key): mixed
	{
		try
		{
			$file = $this->cache_file($key);
			if (!file_exists($file))
			{
				return null;
			}
			$data = $this->read_json_file($file);
			return $data['value'] ?? null;
		}
		catch (\Throwable $e)
		{
			return null;
		}
	}

	public function set(string $key, mixed $value, int $ttl): bool
	{
		try
		{
			$file = $this->cache_file($key);
			$data = ['value' => $value, 'expires' => time() + $ttl];
			return @file_put_contents($file, json_encode($data), LOCK_EX) !== false;
		}
		catch (\Throwable $e)
		{
			return false;
		}
	}

	public function delete(string $key): bool
	{
		try
		{
			$file = $this->cache_file($key);
			return @unlink($file);
		}
		catch (\Throwable $e)
		{
			return false;
		}
	}

	public function increment_counter(string $key, int $window): int
	{
		try
		{
			$file = $this->cache_file("counter:$key");
			$now = time();
			$window_start = $now - $window;

			$data = ['count' => 0, 'window' => $window_start];
			if (file_exists($file))
			{
				$decoded = $this->read_json_file($file);
				if ($decoded && ($decoded['window'] ?? 0) >= $window_start)
				{
					$data = $decoded;
				}
			}

			$data['count']++;
			@file_put_contents($file, json_encode($data), LOCK_EX);
			return $data['count'];
		}
		catch (\Throwable $e)
		{
			return 0;
		}
	}

	public function get_counter(string $key): int
	{
		try
		{
			$file = $this->cache_file("counter:$key");
			if (!file_exists($file))
			{
				return 0;
			}
			$data = $this->read_json_file($file);
			return (int) ($data['count'] ?? 0);
		}
		catch (\Throwable $e)
		{
			return 0;
		}
	}

	public function get_behavior_profile(string $session_id): ?array
	{
		try
		{
			$file = $this->cache_file("behavior:$session_id");
			if (!file_exists($file))
			{
				return null;
			}
			return $this->read_json_file($file);
		}
		catch (\Throwable $e)
		{
			return null;
		}
	}

	public function save_behavior_profile(string $session_id, array $profile, int $ttl): bool
	{
		try
		{
			$file = $this->cache_file("behavior:$session_id");
			$profile['_expires'] = time() + $ttl;
			return @file_put_contents($file, json_encode($profile), LOCK_EX) !== false;
		}
		catch (\Throwable $e)
		{
			return false;
		}
	}

	public function add_to_set(string $key, string $value, int $ttl): bool
	{
		try
		{
			$file = $this->cache_file("set:$key");
			$set = [];
			if (file_exists($file))
			{
				$set = $this->read_json_file($file) ?? [];
			}
			$set[$value] = time() + $ttl;
			return @file_put_contents($file, json_encode($set), LOCK_EX) !== false;
		}
		catch (\Throwable $e)
		{
			return false;
		}
	}

	public function get_set(string $key): array
	{
		try
		{
			$file = $this->cache_file("set:$key");
			if (!file_exists($file))
			{
				return [];
			}
			$set = $this->read_json_file($file) ?? [];
			$now = time();
			$set = array_filter($set, fn($exp) => is_int($exp) && $exp > $now);
			@file_put_contents($file, json_encode($set), LOCK_EX);
			return array_keys($set);
		}
		catch (\Throwable $e)
		{
			return [];
		}
	}

	// =========================================================================
	// GEOIP / CHALLENGE / LOGGING
	// =========================================================================

	public function get_geoip(string $ip): ?array
	{
		return null;
	}

	public function verify_challenge(string $response, string $remote_ip): bool
	{
		return false;
	}

	public function log(string $level, string $message, array $context = []): void
	{
		// Adapter logger contract — called by core / detectors / utilities.
		// Never let logging throw.
		try
		{
			Log::write("[BadBehaviour] [$level] $message " . json_encode($context));
		}
		catch (\Throwable $e)
		{
			// Last-resort: silent fail (we tried twice)
		}
	}

	/**
	 * Return the number of rows affected by the most recent query().
	 *
	 * WackoWiki's database wrapper exposes affected_rows() on the connection.
	 * Without this, LogRetention::do_cleanup() reports cleanup as "successful"
	 * even when zero rows were deleted, blocking future cleanups for
	 * min_interval_seconds (default 6 hours) and causing unbounded log growth.
	 *
	 * Returns null when the connection is unavailable or the value can't be
	 * determined — LogRetention treats null as "unknown" rather than guessing.
	 */
	public function last_query_affected_rows(): ?int
	{
		if ($this->is_postgresql())
		{
			if ($this->last_result === null || $this->last_result === false)
			{
				return null;
			}

			try
			{
				return $this->db->affected_rows($this->last_result);
			}
			catch (\Throwable $e)
			{
				return null;
			}
		}

		try
		{
			$n = $this->db->affected_rows();
			if ($n === false || $n === null)
			{
				return null;
			}
			return (int)$n;
		}
		catch (\Throwable $e)
		{
			// Driver-specific quirks (SQLite sometimes returns -1 or false
			// for DELETE with no matches); fall through to null.
		}
		return null;
	}
}
