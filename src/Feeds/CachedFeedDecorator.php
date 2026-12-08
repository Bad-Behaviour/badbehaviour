<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds;

use BadBehaviour\Core\Interfaces\CacheInterface;
use BadBehaviour\Util\Log;

/**
 * Wraps an IP feed with a shared-cache layer.
 *
 * Fresh entries are served straight from the cache; stale entries are
 * kept as a fallback for when the upstream feed is unreachable.
 */
class CachedFeedDecorator implements IpFeedInterface
{
	public function __construct(
		private IpFeedInterface $feed,
		private CacheInterface $cache,
		private int $ttl = 86400,           // 24 hours fresh
		private int $stale_ttl = 604800     // 7 days stale fallback
		)
		{
		}

	public function get_wrapped_feed(): IpFeedInterface
	{
		return $this->feed;
	}

	/**
	 * @return array<string, list<string>>
	 */
	public function fetch(): array
	{
		$cache_key = 'feed:' . $this->feed->get_source_name();

		// 1. Try fresh cache
		$cached = $this->cache->get($cache_key);
		$fallback = null;
		$cached_at = 0;

		if (is_array($cached) && isset($cached['data'], $cached['fetched']))
		{
			$cached_at = (int) $cached['fetched'];
			$age = time() - $cached_at;

			if ($age < $this->ttl)
			{
				// Fresh - return immediately
				/** @var array<string, list<string>> $data */
				$data = $cached['data'];
				return $data;
			}

			// Stale but within grace period - keep as fallback
			if ($age <= $this->stale_ttl)
			{
				$fallback = $cached['data'];
			}
		}

		// 2. Fetch fresh from source
		try
		{
			$fresh = $this->feed->fetch();

			if ($fresh && $this->validate($fresh))
			{
				$this->cache->set($cache_key, [
					'data' => $fresh,
					'fetched' => time(),
				], $this->ttl);

				return $fresh;
			}

			// Invalid structure
			Log::write("[BadBehaviour] Feed {$this->feed->get_source_name()} returned invalid structure");
		}
		catch (\Throwable $e)
		{
			Log::write("[BadBehaviour] Feed {$this->feed->get_source_name()} fetch failed: " . $e->getMessage());
		}

		// 3. Graceful degradation: return stale cache
		if ($fallback)
		{
			Log::write("[BadBehaviour] Using STALE cache for {$this->feed->get_source_name()} (age: "
				. (time() - $cached_at) . "s)");
			return $fallback;
		}

		// 4. No cache, no fresh - empty array (DNS verification catches real bots)
		Log::write("[BadBehaviour] Feed {$this->feed->get_source_name()} unavailable, no cache");
		return [];
	}

	/**
	 * @param array<string, mixed> $data
	 */
	private function validate(array $data): bool
	{
		// Must have at least one bot with CIDRs
		foreach ($data as $cidrs)
		{
			if (is_array($cidrs) && !empty($cidrs))
			{
				return true;
			}
		}
		return false;
	}

	public function get_source_name(): string
	{
		return $this->feed->get_source_name();
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return $this->feed->get_bot_ids();
	}
}
