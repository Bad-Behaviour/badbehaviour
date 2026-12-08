<?php

declare(strict_types=1);

namespace BadBehaviour\Feeds\Adapters;

use BadBehaviour\Core\Interfaces\CacheInterface;
use BadBehaviour\Feeds\IpFeedInterface;
use BadBehaviour\Util\CaBundleLocator;
use BadBehaviour\Util\Log;

/**
 * Plain-text IP range feed (one CIDR per line).
 *
 * Lines starting with '#' are treated as comments and skipped.
 */
class PlainTextFeed implements IpFeedInterface
{
	public function __construct(
		protected CacheInterface $cache,
		protected string $url,
		protected string $bot_id,
		protected int $ttl = 86400,
		protected int $timeout = 10
		)
		{
		}

	/**
	 * @return array<string, list<string>>
	 */
	public function fetch(): array
	{
		$cache_key = 'ip_feed:' . $this->get_source_name();
		$cached = $this->cache->get($cache_key);

		$fallback = null;
		if (is_array($cached) && isset($cached['data'], $cached['fetched']))
		{
			if (time() - (int) $cached['fetched'] < $this->ttl)
			{
				/** @var array<string, list<string>> $data */
				$data = $cached['data'];
				return $data;
			}
			$fallback = $cached['data'];
		}

		// Try cURL with CA bundle first
		$cidrs = $this->fetch_with_curl();

		// Fallback to stream context
		if ($cidrs === null)
		{
			$cidrs = $this->fetch_with_stream_context();
		}

		if ($cidrs === null || $cidrs === [])
		{
			return $fallback ?? [];
		}

		$data = [$this->bot_id => $cidrs];
		$this->cache->set($cache_key, [
			'data' => $data,
			'fetched' => time(),
		], $this->ttl);

		return $data;
	}

	/**
	 * @return list<string>|null
	 */
	private function fetch_with_curl(): ?array
	{
		$ca_bundle = CaBundleLocator::find();
		if ($ca_bundle === null)
		{
			return null;
		}

		$ch = curl_init($this->url);
		if ($ch === false)
		{
			return null;
		}

		curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
		curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeout);
		curl_setopt($ch, CURLOPT_CAINFO, $ca_bundle);
		$capath = dirname($ca_bundle);
		curl_setopt($ch, CURLOPT_CAPATH, $capath !== '' ? $capath : '.');
		curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);
		curl_setopt($ch, CURLOPT_USERAGENT, 'BadBehaviour/3.0 (+https://github.com/Bad-Behaviour/badbehaviour)');

		$response = curl_exec($ch);
		$http_code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
		$curl_error = curl_error($ch);
		// curl_close() is a no-op since PHP 8.0 and deprecated in 8.5.

		if ($http_code !== 200 || !is_string($response) || $response === '')
		{
			Log::write("[BadBehaviour] PlainTextFeed {$this->get_source_name()} cURL failed: HTTP {$http_code} "
				. ($curl_error ?: ''));
			return null;
		}

		return $this->parse_response($response);
	}

	/**
	 * @return list<string>|null
	 */
	private function fetch_with_stream_context(): ?array
	{
		$ca_bundle = CaBundleLocator::find();

		$context_options = [
			'http' => [
				'timeout' => $this->timeout,
				'user_agent' => 'BadBehaviour/3.0',
			],
		];

		if ($ca_bundle !== null)
		{
			$context_options['ssl'] = [
				'cafile' => $ca_bundle,
				'verify_peer' => true,
				'verify_peer_name' => true,
			];
		}
		else
		{
			Log::write("[BadBehaviour WARNING] No CA bundle for {$this->url}, fetching without SSL verification");
			$context_options['ssl'] = [
				'verify_peer' => false,
				'verify_peer_name' => false,
			];
		}

		$context = stream_context_create($context_options);
		$response = @file_get_contents($this->url, false, $context);

		if (!is_string($response) || $response === '')
		{
			Log::write("[BadBehaviour] PlainTextFeed {$this->get_source_name()} stream context failed");
			return null;
		}

		return $this->parse_response($response);
	}

	/**
	 * @return list<string>
	 */
	private function parse_response(string $response): array
	{
		$lines = explode("\n", $response);
		$cidrs = [];

		foreach ($lines as $line)
		{
			$line = trim($line);
			if ($line === '' || str_starts_with($line, '#'))
			{
				continue;
			}
			$cidrs[] = $line;
		}

		return $cidrs;
	}

	public function get_source_name(): string
	{
		return "plaintext-{$this->bot_id}";
	}

	/**
	 * @return list<string>
	 */
	public function get_bot_ids(): array
	{
		return [$this->bot_id];
	}
}
