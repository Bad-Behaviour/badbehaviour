<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * Anthropic (Claude) crawler IP range feed.
 */
class AnthropicJsonFeed extends AbstractJsonFeed
{
	public function __construct(CacheInterface $cache)
	{
		// Official Anthropic crawler IP ranges feed
		$this->url = 'https://claude.com/crawling/bots.json';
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

		// Anthropic format: { "prefixes": [{ "ipv4Prefix": "...", "ipv6Prefix": "..." }] }
		return ['claude' => $this->extract_cidrs($raw)];
	}

	public function get_source_name(): string
	{
		return 'anthropic-claude';
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return ['claude'];
	}
}
