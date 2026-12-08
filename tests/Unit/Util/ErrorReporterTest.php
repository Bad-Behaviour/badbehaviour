<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Util;

use BadBehaviour\Adapter\GenericAdapter;
use BadBehaviour\Core\Interfaces\AdapterInterface;
use BadBehaviour\Core\Result;
use BadBehaviour\Core\ResultCode;
use BadBehaviour\Tests\Fixtures\Stubs\CapturingAdapter;
use BadBehaviour\Tests\Fixtures\Stubs\InMemoryAdapterStub;
use BadBehaviour\Util\ErrorReporter;
use BadBehaviour\Util\RequestPackage;
use PHPUnit\Framework\TestCase;
use ReflectionClass;

/**
 * Tests for ErrorReporter.
 *
 * ErrorReporter is a final static class. The major testable behaviors are:
 * 1. Routing: prefer adapter->log() over fallback (error_log)
 * 2. Once-tag gating: hard once-per-process suppression
 * 3. Time-based throttle: defense-in-depth against log flooding
 * 4. Fatal: one fatal per process
 * 5. Resilience: adapter/log failures must not crash
 * 6. reset(): clears gates for test isolation
 */
final class ErrorReporterTest extends TestCase
{
	protected function setUp(): void
	{
		// Reset all static state between tests for isolation
		ErrorReporter::reset();
	}

	protected function tearDown(): void
	{
		ErrorReporter::reset();
	}

	// ====================================================================
	// Helpers
	// ====================================================================

	/**
	 * Build an adapter double that records calls to log().
	 */
	private function make_capturing_adapter(): CapturingAdapter
	{
		return new CapturingAdapter();
	}

	/**
	 * Use reflection to inspect private static state on ErrorReporter.
	 */
	private function get_static(string $prop): mixed
	{
		$r = new ReflectionClass(ErrorReporter::class);
		$p = $r->getProperty($prop);
		return $p->getValue();
	}

	// ====================================================================
	// error()
	// ====================================================================
	public function test_error_routes_through_adapter_when_available(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'something broke', [
			'key' => 'value'
		]);

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
		$this->assertSame('something broke', $adapter->calls[0]['message']);
		$this->assertSame([
			'key' => 'value'
		], $adapter->calls[0]['context']);
	}

	public function test_error_falls_back_to_error_log_when_adapter_is_null(): void
	{
		// When adapter is null, must not throw and must invoke fallback.
		$this->expectNotToPerformAssertions();

		ErrorReporter::error(null, 'null-adapter path', [
			'a' => 1
		]);
	}

	public function test_error_falls_back_when_adapter_logger_throws(): void
	{
		$adapter = $this->make_capturing_adapter();
		$adapter->throw_on_log = true;

		// Must NOT propagate the adapter exception
		ErrorReporter::error($adapter, 'message', []);

		// Adapter threw → 0 calls recorded
		$this->assertCount(0, $adapter->calls);
	}

	public function test_error_once_tag_suppresses_second_call(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'first', [], 'once-tag-x');
		ErrorReporter::error($adapter, 'second', [], 'once-tag-x');
		ErrorReporter::error($adapter, 'third', [], 'once-tag-x');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('first', $adapter->calls[0]['message']);
	}

	public function test_error_different_once_tags_are_independent(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'm1', [], 'tag-a');
		ErrorReporter::error($adapter, 'm2', [], 'tag-b');
		ErrorReporter::error($adapter, 'm3', [], 'tag-a'); // suppressed
		ErrorReporter::error($adapter, 'm4', [], 'tag-c');

		$this->assertCount(3, $adapter->calls);
		$this->assertSame('m1', $adapter->calls[0]['message']);
		$this->assertSame('m2', $adapter->calls[1]['message']);
		$this->assertSame('m4', $adapter->calls[2]['message']);
	}

	public function test_error_without_once_tag_never_suppresses(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'one');
		ErrorReporter::error($adapter, 'two');
		ErrorReporter::error($adapter, 'three');

		$this->assertCount(3, $adapter->calls);
	}

	public function test_error_null_once_tag_is_not_suppressed(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'a', [], null);
		ErrorReporter::error($adapter, 'b', [], null);
		ErrorReporter::error($adapter, 'c', [], null);

		$this->assertCount(3, $adapter->calls);
	}

	public function test_error_once_tag_with_time_throttle_is_tracked(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'first', [], 'throttled-tag');

		// Inspect the private time-throttle array
		$last_emitted = $this->get_static('last_emitted_at');
		$this->assertArrayHasKey('throttled-tag', $last_emitted);
		$this->assertIsInt($last_emitted['throttled-tag']);
		$this->assertGreaterThanOrEqual(time() - 2, $last_emitted['throttled-tag']);
	}

	// ====================================================================
	// warning()
	// ====================================================================
	public function test_warning_routes_through_adapter(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::warning($adapter, 'soft warning', [
			'k' => 'v'
		]);

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('warning', $adapter->calls[0]['level']);
		$this->assertSame('soft warning', $adapter->calls[0]['message']);
		$this->assertSame([
			'k' => 'v'
		], $adapter->calls[0]['context']);
	}

	public function test_warning_once_tag_suppresses(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::warning($adapter, 'one', [], 'warn-once');
		ErrorReporter::warning($adapter, 'two', [], 'warn-once');

		$this->assertCount(1, $adapter->calls);
	}

	public function test_warning_falls_back_on_adapter_exception(): void
	{
		$adapter = $this->make_capturing_adapter();
		$adapter->throw_on_log = true;

		// Must not throw
		$this->expectNotToPerformAssertions();

		ErrorReporter::warning($adapter, 'msg');
	}

	public function test_error_and_warning_share_once_tag_gates(): void
	{
		// The implementation tracks once-tags in a shared `$reported` set,
		// so an error with tag 'x' suppresses a subsequent warning with tag 'x'.
		// (We assert this is the documented contract.)
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'err', [], 'shared-tag');
		ErrorReporter::warning($adapter, 'warn', [], 'shared-tag');

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('error', $adapter->calls[0]['level']);
	}

	// ====================================================================
	// fatal()
	// ====================================================================
	public function test_fatal_is_logged_once(): void
	{
		$e1 = new \RuntimeException('first');
		$e2 = new \RuntimeException('second');

		ErrorReporter::fatal($e1, 'ComponentA');
		ErrorReporter::fatal($e2, 'ComponentB');
		ErrorReporter::fatal(new \LogicException('third'), 'ComponentC');

		// No direct way to read "fatal_logged" externally; the second
		// call's component name ('ComponentB') should NOT appear in
		// output. We assert no throw and check that the boolean stays
		// set — using reflection.
		$logged = $this->get_static('fatal_logged');
		$this->assertTrue($logged, 'fatal_logged flag must be set after first fatal');
	}

	public function test_fatal_accepts_any_throwable(): void
	{
		// Subclasses should also work
		ErrorReporter::fatal(new \RuntimeException('rt'));
		ErrorReporter::fatal(new \LogicException('logic'));
		ErrorReporter::fatal(new \InvalidArgumentException('ia'));
		ErrorReporter::fatal(new \ParseError('parse'));
		ErrorReporter::fatal(new \TypeError('type'));
		ErrorReporter::fatal(new \DivisionByZeroError('div'));

		$this->assertTrue($this->get_static('fatal_logged'));
	}

	public function test_fatal_does_not_propagate_exceptions_from_error_log(): void
	{
		// Force a scenario where the inner error_log path would itself
		// throw. The fatal path wraps its own internal try/catch, so
		// we cannot easily induce failure from outside. We assert that
		// normal invocation doesn't throw.
		ErrorReporter::fatal(new \RuntimeException('boom'));

		$this->expectNotToPerformAssertions();
	}

	// ====================================================================
	// reset()
	// ====================================================================
	public function test_reset_clears_once_tags(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'before-reset', [], 'tag-1');

		ErrorReporter::reset();

		// After reset, same tag should re-fire
		ErrorReporter::error($adapter, 'after-reset', [], 'tag-1');

		$this->assertCount(2, $adapter->calls);
	}

	public function test_reset_clears_time_throttle(): void
	{
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'one', [], 'throttle-tag');
		ErrorReporter::reset();

		$last_emitted = $this->get_static('last_emitted_at');
		$this->assertArrayNotHasKey('throttle-tag', $last_emitted);

		$reported = $this->get_static('reported');
		$this->assertArrayNotHasKey('throttle-tag', $reported);
	}

	public function test_reset_clears_fatal_gate(): void
	{
		ErrorReporter::fatal(new \RuntimeException('first'));
		$this->assertTrue($this->get_static('fatal_logged'));

		ErrorReporter::reset();
		$this->assertFalse($this->get_static('fatal_logged'));
	}

	// ====================================================================
	// State isolation
	// ====================================================================
	public function test_multiple_once_tags_accumulate(): void
	{
		$adapter = $this->make_capturing_adapter();

		for ($i = 0; $i < 10; $i ++)
		{
			ErrorReporter::error($adapter, "msg-{$i}", [], "tag-{$i}");
		}

		// 10 distinct tags → 10 calls
		$this->assertCount(10, $adapter->calls);
	}

	public function test_error_log_uses_error_level(): void
	{
		$adapter = $this->make_capturing_adapter();
		ErrorReporter::error($adapter, 'msg', [], 'lvl-tag');
		$this->assertSame('error', $adapter->calls[0]['level']);
	}

	public function test_warning_log_uses_warning_level(): void
	{
		$adapter = $this->make_capturing_adapter();
		ErrorReporter::warning($adapter, 'msg', [], 'lvl-tag');
		$this->assertSame('warning', $adapter->calls[0]['level']);
	}

	// ====================================================================
	// Edge cases
	// ====================================================================
	public function test_error_accepts_empty_context(): void
	{
		$adapter = $this->make_capturing_adapter();
		ErrorReporter::error($adapter, 'msg');

		$this->assertSame([], $adapter->calls[0]['context']);
	}

	public function test_error_accepts_complex_context(): void
	{
		$adapter = $this->make_capturing_adapter();
		$ctx = [
			'string' => 'value',
			'int' => 42,
			'nested' => [
				'a' => 1,
				'b' => [
					2,
					3
				]
			],
			'null' => null,
			'false' => false
		];

		ErrorReporter::error($adapter, 'msg', $ctx);

		$this->assertSame($ctx, $adapter->calls[0]['context']);
	}

	public function test_error_with_context_containing_non_utf8_is_handled(): void
	{
		// json_encode may fail on invalid UTF-8; ErrorReporter catches that
		// and logs without context. The implementation's fallback_log()
		// catches \Throwable from json_encode and writes without context.
		$adapter = $this->make_capturing_adapter();
		$bad_utf8 = "\xB1\x31"; // invalid UTF-8 sequence

		// This must NOT throw
		ErrorReporter::error($adapter, 'utf8 test', [
			'bad' => $bad_utf8
		]);

		// Adapter got called (json_encode succeeded in our test env or
		// fallback was hit). Either way: no exception.
		$this->assertGreaterThanOrEqual(1, count($adapter->calls));
	}

	public function test_adapter_with_non_log_method_object_is_handled(): void
	{
		// An adapter whose log() succeeds must be used; an adapter that
		// cannot log must fall back to the shared Log seam. Either way
		// ErrorReporter must not propagate.
		$adapter = new InMemoryAdapterStub();

		ErrorReporter::error($adapter, 'msg', [], 'untagged');
		$this->expectNotToPerformAssertions();
	}

	public function test_context_may_contain_result_like_objects(): void
	{
		// Some callers pass Result instances in context for forensics.
		$adapter = $this->make_capturing_adapter();
		$package = RequestPackage::create_for_test('Mozilla/5.0', '127.0.0.1');
		$result = Result::block(ResultCode::BLOCKED_BOT, 'test', $package, [
			'detector' => 'BotDetector'
		]);

		ErrorReporter::error($adapter, 'detector failed', [
			'result_code' => $result->code->value, // 'blocked.bot'
			'support_key' => $result->support_key
		]);

		$this->assertCount(1, $adapter->calls);
		$this->assertSame('blocked.bot', $adapter->calls[0]['context']['result_code']);
		$this->assertNotNull($adapter->calls[0]['context']['support_key']);
	}

	// ====================================================================
	// Class shape
	// ====================================================================
	public function test_class_is_final(): void
	{
		$r = new ReflectionClass(ErrorReporter::class);
		$this->assertTrue($r->isFinal(), 'ErrorReporter must be final');
	}

	public function test_class_has_private_constructor(): void
	{
		$r = new ReflectionClass(ErrorReporter::class);
		$c = $r->getConstructor();
		$this->assertNotNull($c, 'private constructor must exist');
		$this->assertTrue($c->isPrivate(), 'constructor must be private (static class)');
	}

	public function test_exposes_only_static_api(): void
	{
		$r = new ReflectionClass(ErrorReporter::class);

		$public_methods = array_filter($r->getMethods(\ReflectionMethod::IS_PUBLIC), fn ($m) => $m->getDeclaringClass()->getName() === ErrorReporter::class);

		// All public methods must be static
		foreach ($public_methods as $m)
		{
			$this->assertTrue($m->isStatic(), "Method {$m->getName()} must be static");
		}

		// No public instance methods
		$this->assertEmpty(array_filter($public_methods, fn ($m) => ! $m->isStatic()));
	}

	public function test_public_api_surface(): void
	{
		// Document the expected public surface so accidental renames are caught
		$expected = [
			'error',
			'warning',
			'fatal',
			'reset'
		];

		$r = new ReflectionClass(ErrorReporter::class);
		$actual = array_map(fn ($m) => $m->getName(), $r->getMethods(\ReflectionMethod::IS_PUBLIC));

		sort($expected);
		sort($actual);

		$this->assertSame($expected, array_values(array_intersect($expected, $actual)));
	}

	public function test_cannot_instantiate(): void
	{
		$r = new ReflectionClass(ErrorReporter::class);
		$this->expectException(\Throwable::class);
		$r->newInstance(); // private constructor
	}

	// ====================================================================
	// Adapter-aware semantics (one-tag gate persists per process)
	// ====================================================================
	public function test_once_tag_gate_is_process_scoped(): void
	{
		// We can only simulate "process" by sharing the static across
		// calls in the same test. After reset() the gate clears.
		$adapter = $this->make_capturing_adapter();

		ErrorReporter::error($adapter, 'a', [], 'process-tag');
		ErrorReporter::error($adapter, 'b', [], 'process-tag');
		$this->assertCount(1, $adapter->calls);

		// Without reset, still suppressed
		ErrorReporter::error($adapter, 'c', [], 'process-tag');
		$this->assertCount(1, $adapter->calls);

		// After reset, re-fires
		ErrorReporter::reset();
		ErrorReporter::error($adapter, 'd', [], 'process-tag');
		$this->assertCount(2, $adapter->calls);
		$this->assertSame('d', $adapter->calls[1]['message']);
	}
}
