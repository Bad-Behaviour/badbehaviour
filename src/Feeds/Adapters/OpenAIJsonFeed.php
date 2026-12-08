<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;

/**
 * OpenAI crawler IP range feed.
 */
class OpenAIJsonFeed extends AbstractJsonFeed
{
	private string $bot_id;

	public function __construct(CacheInterface $cache, string $bot_id, string $url)
	{
		$this->bot_id = $bot_id;
		$this->url = $url;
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

		return [$this->bot_id => $this->extract_cidrs($raw)];
	}

	public function get_source_name(): string
	{
		return "openai-{$this->bot_id}";
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return [$this->bot_id];
	}
}
