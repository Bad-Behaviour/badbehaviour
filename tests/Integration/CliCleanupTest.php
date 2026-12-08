<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Integration;

use BadBehaviour\Configuration;
use BadBehaviour\Tests\Fixtures\Stubs\SqliteTestAdapter;
use BadBehaviour\Util\ErrorReporter;
use BadBehaviour\Util\LogRetention;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

#[CoversClass(LogRetention::class)]
final class CliCleanupTest extends TestCase
{

	private string $temp_db_file;

	private SqliteTestAdapter $adapter;

	protected function setUp(): void
	{
		parent::setUp();
		ErrorReporter::reset();
		// Use a temp file (not :memory:) so the subprocess can open it.
		$this->temp_db_file = tempnam(sys_get_temp_dir(), 'bb_cleanup_test_') . '.sqlite';
		$this->adapter = new SqliteTestAdapter('sqlite:' . $this->temp_db_file);
	}

	protected function tearDown(): void
	{
		ErrorReporter::reset();
		if (file_exists($this->temp_db_file))
		{
			@unlink($this->temp_db_file);
		}
		parent::tearDown();
	}

	private function make_config(int $max_age_days = 7): Configuration
	{
		return Configuration::from_array([
			'log_retention' => [
				'enabled' => true,
				'max_age_days' => $max_age_days,
				'max_rows' => 0,
				'probability_denominator' => 1000,
				'min_interval_seconds' => 60, // short for tests
				'lock_ttl' => 60
			]
		]);
	}

	private function unix_days_ago(int $days): int
	{
		return time() - ($days * 86400);
	}

	/**
	 * Format a timestamp the way the production adapters write the `date`
	 * column: UTC 'Y-m-d H:i:s' (see WackoWikiAdapter::log_request()).
	 */
	private function iso_days_ago(int $days): string
	{
		return gmdate('Y-m-d H:i:s', $this->unix_days_ago($days));
	}

	// ========================================================================
	// In-process tests (fast, deterministic)
	// ========================================================================
	#[Test]
	public function in_process_deletes_rows_older_than_max_age(): void
	{
		// Insert 5 old + 3 recent rows (UTC DATETIME strings)
		for ($i = 0; $i < 5; $i ++)
		{
			$this->adapter->insert_row($this->iso_days_ago(30));
		}
		for ($i = 0; $i < 3; $i ++)
		{
			$this->adapter->insert_row($this->iso_days_ago(1));
		}

		$this->assertSame(8, $this->adapter->count_rows());

		$retention = new LogRetention(adapter: $this->adapter, config: $this->make_config(max_age_days: 7), cache: $this->adapter);

		$result = $retention->force_cleanup_now();

		$this->assertNotNull($result);
		$this->assertTrue($result->success);
		$this->assertSame(5, $result->rows_deleted);
		$this->assertSame(1, $result->iterations);
		$this->assertSame('age', $result->limit_by);

		// Only the 3 recent rows should remain.
		$this->assertSame(3, $this->adapter->count_rows());
		$dates = $this->adapter->list_dates();
		foreach ($dates as $date)
		{
			$this->assertGreaterThanOrEqual(
				gmdate('Y-m-d H:i:s', $this->unix_days_ago(7)),
				$date,
				"Surviving row $date should not be older than 7 days"
			);
		}
	}

	#[Test]
	public function in_process_skips_empty_table(): void
	{
		$retention = new LogRetention(adapter: $this->adapter, config: $this->make_config(), cache: $this->adapter);

		$result = $retention->force_cleanup_now();

		$this->assertNotNull($result);
		$this->assertSame(0, $result->rows_deleted);
		// force_cleanup_now() always runs at least one DELETE, even on empty table.
		// The query executes but affects 0 rows.
		$this->assertSame(1, $result->iterations);
		$this->assertSame(0, $this->adapter->count_rows());
	}

	#[Test]
	public function in_process_uses_newest_row_as_cutoff_anchor(): void
	{
		// Newest row is 20 days old. With max_age_days=7, cutoff = newest - 7d.
		// Rows older than 20-7 = 13 days should be deleted.
		// (i.e., the 20-day-old row survives; the 30-day-old row does not)
		$this->adapter->insert_row($this->iso_days_ago(30));
		$this->adapter->insert_row($this->iso_days_ago(20));

		$retention = new LogRetention(adapter: $this->adapter, config: $this->make_config(max_age_days: 7), cache: $this->adapter);

		$result = $retention->force_cleanup_now();

		$this->assertNotNull($result);
		$this->assertSame(1, $result->rows_deleted);
		$this->assertSame(1, $this->adapter->count_rows()); // ← FIX: 1 row survives, not 2
	}

	// ========================================================================
	// CLI subprocess tests (end-to-end)
	// ========================================================================
	#[Test]
	public function cli_subprocess_deletes_old_rows_and_exits_zero(): void
	{
		// Insert old + recent rows (UTC DATETIME strings)
		for ($i = 0; $i < 4; $i ++)
		{
			$this->adapter->insert_row($this->iso_days_ago(30));
		}
		$this->adapter->insert_row($this->iso_days_ago(1));

		$this->assertSame(5, $this->adapter->count_rows());

		// Run the CLI as a subprocess
		$output = $this->run_cli();

		$this->assertSame(0, $output['exit'], "CLI failed:\n" . $output['stdout'] . "\n" . $output['stderr']);

		// Verify stdout contains expected sections
		$this->assertStringContainsString('BadBehaviour log retention cleanup', $output['stdout']);
		$this->assertStringContainsString('max_age_days:', $output['stdout']);
		$this->assertStringContainsString('rows_deleted:', $output['stdout']);

		// Verify the deletion actually happened
		// Open a fresh adapter (subprocess wrote the DB)
		$verify = new SqliteTestAdapter('sqlite:' . $this->temp_db_file);
		$this->assertSame(1, $verify->count_rows(), 'CLI did not delete old rows');
	}

	#[Test]
	public function cli_subprocess_exits_zero_when_nothing_to_clean(): void
	{
		// Empty table
		$output = $this->run_cli();

		$this->assertSame(0, $output['exit'], "CLI failed on empty table:\n" . $output['stdout']);
		$this->assertStringContainsString('Nothing to clean', $output['stdout']);
	}

	/**
	 * Invoke bin/cleanup-logs.php as a subprocess with the temp DB wired in.
	 *
	 * @return array{exit: int, stdout: string, stderr: string}
	 */
	private function run_cli(): array
	{
		$cli = realpath(__DIR__ . '/../../bin/cleanup-logs.php');
		if ($cli === false)
		{
			$this->markTestSkipped('bin/cleanup-logs.php not found');
		}

		$cmd = sprintf('%s %s 2>&1', escapeshellarg(PHP_BINARY), escapeshellarg($cli));

		$descriptors = [
			0 => [
				'pipe',
				'r'
			],
			1 => [
				'pipe',
				'w'
			],
			2 => [
				'pipe',
				'w'
			]
		];

		$env = [
			'BB_DB_DSN' => 'sqlite:' . $this->temp_db_file,
			'BB_DB_TABLE' => 'bad_behaviour',
			'PATH' => getenv('PATH')
		];

		$proc = proc_open($cmd, $descriptors, $pipes, dirname($cli), $env);
		if (! is_resource($proc))
		{
			$this->markTestSkipped('Could not start subprocess');
		}

		fclose($pipes[0]);
		$stdout = stream_get_contents($pipes[1]);
		$stderr = stream_get_contents($pipes[2]);
		fclose($pipes[1]);
		fclose($pipes[2]);

		$exit = proc_close($proc);

		return [
			'exit' => $exit,
			'stdout' => $stdout,
			'stderr' => $stderr
		];
	}
}
