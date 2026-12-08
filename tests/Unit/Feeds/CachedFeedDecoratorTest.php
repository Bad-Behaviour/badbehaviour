<?php
// tests/Unit/Feeds/CachedFeedDecoratorTest.php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Feeds;

use BadBehaviour\Feeds\CachedFeedDecorator;
use BadBehaviour\Feeds\IpFeedInterface;
use BadBehaviour\Core\Interfaces\CacheInterface;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\Stub;

class MockFeed implements IpFeedInterface
{

	/** @var array<string, list<string>> */
	private array $data;

	private bool $should_fail = false;

	/**
	 * @param array<string, list<string>> $data
	 */
	public function __construct(array $data = [])
	{
		$this->data = $data;
	}

	public function set_should_fail(bool $fail): void
	{
		$this->should_fail = $fail;
	}

	public function fetch(): array
	{
		if ($this->should_fail)
		{
			throw new \Exception('Feed failed');
		}
		return $this->data;
	}

	public function get_source_name(): string
	{
		return 'mock-feed';
	}

	public function get_bot_ids(): array
	{
		return [
			'mockbot'
		];
	}
}

class CachedFeedDecoratorTest extends TestCase
{

	private CacheInterface&Stub $cache;

	private MockFeed $inner_feed;

	private CachedFeedDecorator $decorator;

	protected function setUp(): void
	{
		$this->cache = $this->createStub(CacheInterface::class);
		$this->inner_feed = new MockFeed([
			'mockbot' => [
				'1.2.3.4/32'
			]
		]);
		$this->decorator = new CachedFeedDecorator($this->inner_feed, $this->cache, 3600);
	}

	public function test_returns_fresh_cache(): void
	{
		$cached = [
			'data' => [
				'mockbot' => [
					'1.2.3.4/32'
				]
			],
			'fetched' => time()
		];

		$this->cache->method('get')->willReturn($cached);

		$result = $this->decorator->fetch();

		$this->assertEquals([
			'mockbot' => [
				'1.2.3.4/32'
			]
		], $result);
	}

	public function test_returns_stale_cache_on_failure(): void
	{
		$stale_cache = [
			'data' => [
				'mockbot' => [
					'1.2.3.4/32'
				]
			],
			'fetched' => time() - 7200 // 2 hours ago (stale but within grace)
		];

		$this->cache->method('get')->willReturn($stale_cache);
		$this->inner_feed->set_should_fail(true);

		$result = $this->decorator->fetch();

		$this->assertEquals([
			'mockbot' => [
				'1.2.3.4/32'
			]
		], $result);
	}

	public function test_returns_empty_on_total_failure(): void
	{
		$this->cache->method('get')->willReturn(null);
		$this->inner_feed->set_should_fail(true);

		$result = $this->decorator->fetch();

		$this->assertEquals([], $result);
	}

	public function test_get_wrapped_feed(): void
	{
		$wrapped = $this->decorator->get_wrapped_feed();
		$this->assertSame($this->inner_feed, $wrapped);
	}
}
