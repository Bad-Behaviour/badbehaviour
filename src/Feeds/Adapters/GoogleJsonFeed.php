<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * Aggregates all five Google-published IP range feeds.
 *
 * Google splits its ranges into three verification families:
 *
 *   1. googlebot              — common + special crawlers
 *   2. google_user_triggered  — user-triggered fetchers (Translate, PageSpeed, ...)
 *   3. google_user_triggered_agents — Google-Agent, direct IP match only
 *
 * Each family is published under its own JSON endpoint, so this adapter
 * fetches them all and merges the results per bot ID.
 */
class GoogleJsonFeed extends AbstractJsonFeed
{
	/**
	 * @var array<string, array{url: string, bot_ids: list<string>}>
	 */
	private array $feed_configs = [
		'common_crawlers' => [
			'url' => 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json',
			'bot_ids' => ['googlebot'],
		],
		'special_crawlers' => [
			'url' => 'https://developers.google.com/static/crawling/ipranges/special-crawlers.json',
			'bot_ids' => ['googlebot'],
		],
		'user_triggered' => [
			'url' => 'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json',
			'bot_ids' => ['google_user_triggered'],
		],
		'user_triggered_google' => [
			'url' => 'https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json',
			'bot_ids' => ['google_user_triggered'],
		],
		'user_triggered_agents' => [
			'url' => 'https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json',
			'bot_ids' => ['google_user_triggered_agents'],
		],
	];

	/**
	 * @var list<string>
	 */
	private array $enabled_feeds = [];

	/**
	 * @param list<string> $enabled_feeds Feed keys to fetch; empty means "all".
	 */
	public function __construct(CacheInterface $cache, array $enabled_feeds = [])
	{
		parent::__construct($cache);
		$this->enabled_feeds = $enabled_feeds !== [] ? array_values($enabled_feeds) : array_keys($this->feed_configs);
	}

	/**
	 * @return array<string, list<string>>
	 */
	public function fetch(): array
	{
		$all = [];

		foreach ($this->enabled_feeds as $feed_key)
		{
			if (!isset($this->feed_configs[$feed_key]))
			{
				continue;
			}

			$config = $this->feed_configs[$feed_key];
			$raw = $this->fetch_url($config['url']);
			if ($raw === null)
			{
				continue;
			}

			$cidrs = $this->extract_cidrs($raw);
			if ($cidrs === [])
			{
				continue;
			}

			foreach ($config['bot_ids'] as $bot_id)
			{
				$all[$bot_id] = array_values(array_unique(array_merge($all[$bot_id] ?? [], $cidrs)));
			}
		}

		return $all;
	}

	public function get_source_name(): string
	{
		return 'google';
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return ['googlebot', 'google_user_triggered', 'google_user_triggered_agents'];
	}
}
