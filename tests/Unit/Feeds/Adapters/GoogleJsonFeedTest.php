<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;
use BadBehaviour\Feeds\Adapters\GoogleJsonFeed;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\Stub;

#[CoversClass(GoogleJsonFeed::class)]
final class GoogleJsonFeedTest extends TestCase
{
	private GoogleJsonFeed $feed;

	private CacheInterface&Stub $cache;

	protected function setUp(): void
	{
		parent::setUp();

		$this->cache = $this->createStub(CacheInterface::class);
		$this->feed = new GoogleJsonFeed($this->cache);
	}

	#[Test]
	public function test_get_source_name(): void
	{
		$this->assertSame('google', $this->feed->get_source_name());
	}

	#[Test]
	public function test_get_bot_ids(): void
	{
		$this->assertSame(
			['googlebot', 'google_user_triggered', 'google_user_triggered_agents'],
			$this->feed->get_bot_ids()
		);
	}

	#[Test]
	public function test_fetch_merges_prefixes_per_bot_id(): void
	{
		$payloads = [
			'common-crawlers.json' => [
				'prefixes' => [
					['ipv4Prefix' => '64.233.160.0/19'],
					['ipv6Prefix' => '2607:f8b0:4000::/36'],
				],
			],
			'special-crawlers.json' => [
				'prefixes' => [
					['ipv4Prefix' => '66.249.64.0/19'],
				],
			],
			'user-triggered-fetchers.json' => [
				'prefixes' => [
					['ipv4Prefix' => '34.0.0.0/10'],
				],
			],
			'user-triggered-fetchers-google.json' => [
				'prefixes' => [
					['ipv4Prefix' => '35.0.0.0/10'],
				],
			],
			'user-triggered-agents.json' => [
				'prefixes' => [
					['ipv6Prefix' => '2001:4860:c::/124'],
				],
			],
		];

		$feed = new class ($this->cache, $payloads) extends GoogleJsonFeed
		{
			/**
			 * @param array<string, array<string, mixed>> $payloads
			 */
			public function __construct(CacheInterface $cache, private array $payloads)
			{
				parent::__construct($cache);
			}

			protected function fetch_url(string $url): ?array
			{
				$name = basename(parse_url($url, PHP_URL_PATH) ?: $url);
				return $this->payloads[$name] ?? null;
			}
		};

		$result = $feed->fetch();

		$this->assertSame(
			['googlebot', 'google_user_triggered', 'google_user_triggered_agents'],
			array_keys($result)
		);
		$this->assertSame(
			['64.233.160.0/19', '2607:f8b0:4000::/36', '66.249.64.0/19'],
			$result['googlebot']
		);
		$this->assertSame(
			['34.0.0.0/10', '35.0.0.0/10'],
			$result['google_user_triggered']
		);
		$this->assertSame(
			['2001:4860:c::/124'],
			$result['google_user_triggered_agents']
		);
	}

	#[Test]
	public function test_fetch_skips_unreachable_feeds(): void
	{
		$feed = new class ($this->cache) extends GoogleJsonFeed
		{
			protected function fetch_url(string $url): ?array
			{
				return null;
			}
		};

		$this->assertSame([], $feed->fetch());
	}

	#[Test]
	public function test_fetch_ignores_malformed_prefix_entries(): void
	{
		$feed = new class ($this->cache) extends GoogleJsonFeed
		{
			protected function fetch_url(string $url): ?array
			{
				if (str_ends_with($url, 'common-crawlers.json'))
				{
					return [
						'prefixes' => [
							['ipv4Prefix' => '64.233.160.0/19'],
							['ipv4Prefix' => ''],
							'not-an-array',
							['ipv4Prefix' => 42],
						],
					];
				}
				return null;
			}
		};

		$result = $feed->fetch();

		$this->assertSame(['64.233.160.0/19'], $result['googlebot'] ?? []);
	}
}
