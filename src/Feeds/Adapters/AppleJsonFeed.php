<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * Applebot crawler IP range feed.
 */
class AppleJsonFeed extends AbstractJsonFeed
{
	public function __construct(CacheInterface $cache)
	{
		// Official Apple crawler IP ranges feed
		$this->url = 'https://search.developer.apple.com/applebot.json';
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

		// Apple format: { "prefixes": [{ "ipv4Prefix": "...", "ipv6Prefix": "..." }] }
		$cidrs = $this->extract_cidrs($raw);

		// Applebot covers both search and AI crawler
		return [
			'applebot' => $cidrs,
			'apple_ai' => $cidrs, // Same ranges for Applebot-Extended
		];
	}

	public function get_source_name(): string
	{
		return 'applebot-official';
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return ['applebot', 'apple_ai'];
	}
}
