<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds;

/**
 * Contract for a source of bot IP ranges.
 */
interface IpFeedInterface
{
	/**
	 * @return array<string, list<string>> Bot ID => CIDR[]
	 */
	public function fetch(): array;

	public function get_source_name(): string;

	/**
	 * Which bots this feed covers.
	 *
	 * @return list<string>
	 */
	public function get_bot_ids(): array;
}
