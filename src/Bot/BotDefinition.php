<?php

declare(strict_types=1);

namespace BadBehaviour\Bot;

use BadBehaviour\Bot\BotCategory;
use BadBehaviour\Bot\BotAction;

/**
 * Immutable description of a single bot.
 *
 * A bot is identified by any combination of:
 *   - user-agent patterns (substring match, case-insensitive)
 *   - host patterns (reverse-DNS suffix match)
 *   - IP ranges (CIDR match)
 *
 * Verification signals (`verify_dns`, `dns_suffixes`) decide whether a
 * UA/IP match is trusted enough to act on (allow / challenge / block).
 */
readonly class BotDefinition
{
	/**
	 * @param string[]             $user_agent_patterns      Lower-cased-independent UA fragments to match.
	 * @param string[]             $host_patterns            Reverse-DNS suffixes this bot may present.
	 * @param string[]             $ip_ranges                CIDR blocks owned by this bot.
	 * @param string[]             $dns_suffixes             Suffixes used to validate reverse-DNS results.
	 * @param string[]             $ip_ranges_feed_urls      Feed URLs providing additional CIDR blocks.
	 */
	public function __construct(
		public string $id,
		public string $name,
		public array $user_agent_patterns,
		public array $host_patterns,
		public array $ip_ranges,
		public bool $verify_dns = false,
		public array $dns_suffixes = [],
		public BotCategory $category = BotCategory::UNKNOWN,
		public ?string $robots_txt_token = null,
		public string $description = '',
		public string $info_url = '',
		public array $ip_ranges_feed_urls = [],
		public BotAction $default_action = BotAction::ALLOW,
	)
	{
	}

	/**
	 * Return all DNS suffixes this bot may reverse-resolve to.
	 *
	 * Always returns an array (never null/empty when not used). Returns
	 * an empty array when the bot has no DNS verification configured —
	 * callers should check `$def->verify_dns` first.
	 *
	 * @return string[] List of suffixes to match against
	 */
	public function get_dns_suffixes(): array
	{
		return $this->dns_suffixes;
	}
}
