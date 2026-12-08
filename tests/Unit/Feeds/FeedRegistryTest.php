<?php
// tests/Unit/Feeds/FeedRegistryTest.php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Feeds;

use BadBehaviour\Feeds\FeedRegistry;
use BadBehaviour\Core\Interfaces\CacheInterface;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\Stub;

class FeedRegistryTest extends TestCase
{

	private FeedRegistry $registry;

	private CacheInterface&Stub $cache;

	protected function setUp(): void
	{
		$this->cache = $this->createStub(CacheInterface::class);
		$this->registry = new FeedRegistry($this->cache);
	}

	public function test_get_feed_status(): void
	{
		$status = $this->registry->get_feed_status();

		$this->assertNotEmpty($status);

		// Check expected feeds
		$this->assertArrayHasKey('google', $status);
		$this->assertArrayHasKey('bing', $status);
		$this->assertArrayHasKey('anthropic', $status);
		$this->assertArrayHasKey('apple', $status);

		foreach ($status as $name => $info)
		{
			$this->assertArrayHasKey('source', $info);
			$this->assertArrayHasKey('bots', $info);
			$this->assertIsArray($info['bots']);
		}
	}

	public function test_fetch_all_returns_merged(): void
	{
		// This would need mocked feeds - skip for now
		$this->markTestSkipped('Requires mocked feed adapters');
	}
}
