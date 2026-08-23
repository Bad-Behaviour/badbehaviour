<?php
/**
 * bin/test-log-retention-pinning.php
 *
 * Regression test for the bug where LogRetention::do_cleanup() emitted
 * SQL that silently failed against WackoWikiAdapter's DATETIME column:
 *
 *   DELETE FROM `wacko_bad_behaviour` WHERE `date` < 1735689600
 *
 * MySQL coerced the int to "1735689600" (year 2309), no rows matched,
 * cleanup appeared to succeed, logs grew unbounded.
 *
 * After the fix, the adapter owns the SQL via
 * AdapterInterface::build_log_retention_delete_sql(), formats the
 * cutoff as a DATETIME literal, and preserves operator-pinned rows
 * (where `check` = 1).
 */

declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use BadBehaviour\Adapter\GenericAdapter;
use BadBehaviour\Adapter\MediaWikiAdapter;
use BadBehaviour\Adapter\WackoWikiAdapter;
use BadBehaviour\Core\Interfaces\AdapterInterface;

$tests_passed = 0;
$tests_failed = 0;

function check(bool $cond, string $msg, int &$passed, int &$failed): void
{
    if ($cond) {
        $passed++;
        echo "  ✓ $msg\n";
        return;
    }
    $failed++;
    echo "  ✗ FAIL: $msg\n";
}

function header_line(string $s): void
{
    echo "\n=== $s ===\n";
}

// =============================================================================
// Mock DB factory for WackoWikiAdapter
// =============================================================================

function make_wacko_db(): object
{
    return new class {
        public string $table_prefix = 'wacko_';
        public string $abuse_email = 'admin@example.com';

        public function q(string $value): string
        {
            return "'" . addslashes($value) . "'";
        }

        public function ll_query(string $sql)
        {
            return true;
        }

        public function fetch_assoc($result)
        {
            return false;
        }

        public function is_sqlite(): bool
        {
            return false;
        }

        public function load_all(string $sql, bool $something = false): array
        {
            return [];
        }
    };
}

function make_mediawiki_db(): object
{
    return new class {
        public function tableName(string $name): string { return $name; }
        public function insert(string $table, array $rows, string $fname): bool { return true; }
        public function query(string $sql): bool { return true; }
        public function select(...$args) { return false; }
        public function fieldExists(...$args): bool { return false; }
        public function affectedRows(): int { return 0; }
    };
}

function build_adapter(string $which): AdapterInterface
{
    return match ($which) {
        'generic'   => new GenericAdapter(),
        'wacko'     => new WackoWikiAdapter(make_wacko_db()),
        'mediawiki' => new MediaWikiAdapter(make_mediawiki_db(), '', 'admin@example.com', '/'),
        default     => throw new \InvalidArgumentException("Unknown adapter: {$which}"),
    };
}

// =============================================================================
// Test 1: WackoWikiAdapter.build_log_retention_delete_sql() format
// =============================================================================
header_line('Test 1: WackoWikiAdapter emits DATETIME-literal cutoff');

$wacko = new WackoWikiAdapter(make_wacko_db());

$cutoff = 1735689600; // 2025-01-01 00:00:00 UTC
$sql = $wacko->build_log_retention_delete_sql(
    log_table: 'wacko_bad_behaviour',
    cutoff: $cutoff,
    mode: 'age',
    chunk_size: 1000,
    max_rows: 0,
);

echo "  SQL: {$sql}\n";

check(
    $sql !== null,
    "WackoWikiAdapter returns non-null SQL for 'age' mode",
    $tests_passed,
    $tests_failed
);

check(
    preg_match("/`date` < '\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'/", $sql) === 1,
    "WackoWikiAdapter formats cutoff as DATETIME literal (not unix int)",
    $tests_passed,
    $tests_failed
);

check(
    !preg_match("/`date` < \d{10}/", $sql),
    "WackoWikiAdapter does NOT emit raw unix-timestamp int (the bug)",
    $tests_passed,
    $tests_failed
);

$expected_date = gmdate('Y-m-d H:i:s', $cutoff);
check(
    str_contains($sql, "{$expected_date}"),
    "WackoWikiAdapter cutoff matches gmdate('Y-m-d H:i:s', cutoff): {$expected_date}",
    $tests_passed,
    $tests_failed
);

// =============================================================================
// Test 2: WackoWikiAdapter preserves pinned rows (check = 0 clause)
// =============================================================================
header_line('Test 2: WackoWikiAdapter preserves operator-pinned rows');

check(
    str_contains($sql, '`check` = 0'),
    "WackoWikiAdapter 'age' DELETE includes `check` = 0 (preserves pinned rows)",
    $tests_passed,
    $tests_failed
);

// Also verify 'rows' mode preserves pinned rows
$rows_sql = $wacko->build_log_retention_delete_sql(
    log_table: 'wacko_bad_behaviour',
    cutoff: $cutoff,
    mode: 'rows',
    chunk_size: 500,
    max_rows: 10000,
);

echo "  Rows-mode SQL: {$rows_sql}\n";

check(
    $rows_sql !== null,
    "WackoWikiAdapter returns non-null SQL for 'rows' mode",
    $tests_passed,
    $tests_failed
);

check(
    str_contains($rows_sql, '`check` = 0'),
    "WackoWikiAdapter 'rows' DELETE also includes `check` = 0",
    $tests_passed,
    $tests_failed
);

check(
    str_contains($rows_sql, 'LIMIT 500'),
    "WackoWikiAdapter 'rows' DELETE honors chunk_size (500)",
    $tests_passed,
    $tests_failed
);

check(
    str_contains($rows_sql, 'ORDER BY `date` ASC'),
    "WackoWikiAdapter 'rows' DELETE orders by date ASC (delete oldest first)",
    $tests_passed,
    $tests_failed
);

// =============================================================================
// Test 3: MediaWikiAdapter emits DATETIME-literal cutoff
// =============================================================================
header_line('Test 3: MediaWikiAdapter emits DATETIME-literal cutoff');

$mw = new MediaWikiAdapter(make_mediawiki_db(), '', 'admin@example.com', '/');

$mw_sql = $mw->build_log_retention_delete_sql(
    log_table: 'bad_behaviour',
    cutoff: $cutoff,
    mode: 'age',
    chunk_size: 1000,
    max_rows: 0,
);

echo "  SQL: {$mw_sql}\n";

check(
    $mw_sql !== null,
    "MediaWikiAdapter returns non-null SQL for 'age' mode",
    $tests_passed,
    $tests_failed
);

check(
    preg_match("/`date` < '\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}'/", $mw_sql) === 1,
    "MediaWikiAdapter formats cutoff as DATETIME literal",
    $tests_passed,
    $tests_failed
);

check(
    !str_contains($mw_sql, '`check`'),
    "MediaWikiAdapter does NOT include `check` clause (no such column)",
    $tests_passed,
    $tests_failed
);

// =============================================================================
// Test 4: GenericAdapter returns null (no DB)
// =============================================================================
header_line('Test 4: GenericAdapter returns null (no DB to clean)');

$generic = new GenericAdapter();
$generic_sql = $generic->build_log_retention_delete_sql(
    log_table: 'bad_behaviour',
    cutoff: $cutoff,
    mode: 'age',
    chunk_size: 1000,
    max_rows: 0,
);

check(
    $generic_sql === null,
    "GenericAdapter returns null (no DB connection, nothing to clean)",
    $tests_passed,
    $tests_failed
);

// =============================================================================
// Test 5: LogRetention.build_delete_sql() delegates without guessing
// =============================================================================
header_line('Test 5: LogRetention.build_delete_sql() delegates to adapter');

use BadBehaviour\Configuration;
use BadBehaviour\Util\LogRetention;

$retention = new LogRetention(
    adapter: $wacko,
    config: Configuration::from_array([], $wacko),
    cache: $wacko,  // Wacko implements CacheInterface
);

$reflection = new ReflectionClass($retention);
$method = $reflection->getMethod('build_delete_sql');
$method->setAccessible(true);

$retention_sql = $method->invoke(
    $retention,
    'wacko_bad_behaviour',
    $cutoff,
    0,        // max_rows
    'age',    // limit_by
);

echo "  LogRetention SQL: {$retention_sql}\n";

check(
    $retention_sql === $sql,
    "LogRetention.build_delete_sql() returns exactly what adapter produces",
    $tests_passed,
    $tests_failed
);

// =============================================================================
// Test 6: All documented adapters implement the method
// =============================================================================
header_line('Test 6: All documented adapters implement the method');

$adapters = [
	'GenericAdapter'    => new GenericAdapter(),
	'WackoWikiAdapter'  => $wacko,
	'MediaWikiAdapter'  => $mw,
];

foreach ($adapters as $class => $instance) {
	check(
		method_exists($instance, 'build_log_retention_delete_sql'),
		"{$class}::build_log_retention_delete_sql() exists",
		$tests_passed,
		$tests_failed
		);
}

// Verify the method signature is stable — if someone changes the
// parameters, LogRetention will break. Pin the signature via reflection.
$signature = (new ReflectionMethod($wacko, 'build_log_retention_delete_sql'))
->getParameters();

$expected_params = ['log_table', 'cutoff', 'mode', 'chunk_size', 'max_rows'];
$actual_params = array_map(fn($p) => $p->getName(), $signature);

check(
	$actual_params === $expected_params,
	"WackoWikiAdapter::build_log_retention_delete_sql() signature: "
	. implode(', ', $actual_params),
	$tests_passed,
	$tests_failed
	);

// =============================================================================
// Summary
// =============================================================================
echo "\n=== Summary ===\n";
echo "  Passed: {$tests_passed}\n";
echo "  Failed: {$tests_failed}\n";

if ($tests_failed > 0) {
    echo "\n✗ {$tests_failed} check(s) FAILED.\n";
    echo "The DATETIME bug is NOT fully fixed.\n";
    echo "Re-verify:\n";
    echo "  1. WackoWikiAdapter::build_log_retention_delete_sql() formats cutoff via gmdate()\n";
    echo "  2. LogRetention::build_delete_sql() delegates without probing column types\n";
    echo "  3. GenericAdapter returns null (no DB) — doesn't pretend to know the schema\n";
    exit(1);
}

echo "\n✓ All log retention pinning checks passed.\n";
exit(0);