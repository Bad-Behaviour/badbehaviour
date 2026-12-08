<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Fixtures\Stubs;

use BadBehaviour\Adapter\GenericAdapter;

/**
 * GenericAdapter double that records every log() call.
 *
 * Tests that need to assert on the adapter's logging behaviour use this
 * instead of an anonymous class: a named class keeps the extra public
 * properties visible to static analysis.
 */
class CapturingAdapter extends GenericAdapter
{
	/**
	 * Every log() call recorded so far.
	 *
	 * @var list<array{level: string, message: string, context: array<string, mixed>}>
	 */
	public array $calls = [];

	/**
	 * When true, log() throws — used to exercise ErrorReporter's fallback.
	 */
	public bool $throw_on_log = false;

	/**
	 * @param array<string, mixed> $context
	 */
	public function log(string $level, string $message, array $context = []): void
	{
		if ($this->throw_on_log)
		{
			throw new \RuntimeException('adapter logger exploded');
		}

		$this->calls[] = [
			'level' => $level,
			'message' => $message,
			'context' => $context,
		];
	}
}
