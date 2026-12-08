<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * Generic JSON IP range feed for any bot publishing the standard
 * `{ "prefixes": [ { "ipv4Prefix": ..., "ipv6Prefix": ... } ] }` shape.
 */
class GenericJsonFeed extends AbstractJsonFeed
{
	private string $bot_id;

	/**
	 * @param list<string> $expected_keys Top-level JSON keys required for validity.
	 */
	public function __construct(
		CacheInterface $cache,
		string $bot_id,
		string $url,
		array $expected_keys = ['prefixes']
	)
	{
		$this->url = $url;
		$this->expected_keys = $expected_keys;
		$this->bot_id = $bot_id;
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

		return [$this->bot_id => $this->extract_cidrs($raw)];
	}

	public function get_source_name(): string
	{
		return "generic-{$this->bot_id}";
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return [$this->bot_id];
	}
}
