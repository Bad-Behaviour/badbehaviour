<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * Bingbot crawler IP range feed.
 */
class BingJsonFeed extends AbstractJsonFeed
{
	public function __construct(CacheInterface $cache)
	{
		$this->url = 'https://www.bing.com/toolbox/bingbot.json';
		$this->expected_keys = ['prefixes'];
		parent::__construct($cache);
	}

	/**
	 * @return array<string, list<string>>
	 */
	public function fetch(): array
	{
		$raw = parent::fetch();
		if (!$raw)
		{
			return [];
		}

		return ['bingbot' => $this->extract_cidrs($raw)];
	}

	public function get_source_name(): string
	{
		return 'bingbot-json';
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return ['bingbot'];
	}
}
