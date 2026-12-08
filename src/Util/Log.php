<?php

declare(strict_types=1);

namespace BadBehaviour\Util;

/**
 * Thin logging seam for the whole library.
 *
 * Every diagnostic BadBehaviour emits goes through this class. That
 * gives host applications a single place to redirect library chatter
 * into their own logging system, and keeps the test suite from
 * polluting PHPUnit's output buffer.
 *
 * === WHY NOT error_log() DIRECTLY ===
 *
 * error_log() writes to the SAPI error logger, which is safe for a
 * web request — it never corrupts the response body. But it is a
 * global side effect: it cannot be intercepted, routed, or silenced.
 * Routing through Log::write() keeps the default behaviour identical
 * while making the destination replaceable.
 *
 * === USAGE ===
 *
 *   // Default: PHP's error_log()
 *   Log::write('[BadBehaviour] something happened');
 *
 *   // Redirect into the host application's logger:
 *   Log::set_sink(static function (string $message): void {
 *       $logger->info($message);
 *   });
 *
 * The sink must never throw — Log::write() swallows sink failures so
 * a broken logger cannot take the request down with it.
 */
final class Log
{
	/**
	 * Replacement sink.
	 *
	 * @var (callable(string): void)|null
	 */
	private static $sink = null;

	/**
	 * Emit a diagnostic message.
	 */
	public static function write(string $message): void
	{
		$sink = self::$sink;

		if ($sink !== null)
		{
			try
			{
				$sink($message);
			}
			catch (\Throwable $e)
			{
				// A broken sink must never break the request.
			}
			return;
		}

		try
		{
			error_log($message);
		}
		catch (\Throwable $e)
		{
			// Nothing left to do — swallow.
		}
	}

	/**
	 * Install a replacement sink.
	 *
	 * Pass null to restore the default error_log() behaviour.
	 *
	 * @param (callable(string): void)|null $sink
	 */
	public static function set_sink(?callable $sink): void
	{
		self::$sink = $sink;
	}

	/**
	 * Restore the default error_log() sink.
	 */
	public static function reset_sink(): void
	{
		self::$sink = null;
	}
}
