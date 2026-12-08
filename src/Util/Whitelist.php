<?php

declare(strict_types=1);

namespace BadBehaviour\Util;

/**
 * Loader for the operator-maintained whitelist INI file.
 *
 * The whitelist lives in `config/bb_whitelist.conf` and is grouped into
 * INI sections (one per whitelist dimension):
 *
 *	[ip]
 *	198.51.100.0/24
 *
 *	[useragent]
 *	Googlebot
 *
 * Every adapter exposes the whitelist through the same contract, so the
 * parsing lives here instead of being duplicated per adapter.
 */
final class Whitelist
{
	/**
	 * The whitelist dimensions, in the order the contract declares them.
	 *
	 * @var list<string>
	 */
	public const SECTIONS = ['ip', 'useragent', 'url', 'asn', 'country'];

	/**
	 * An empty whitelist.
	 *
	 * @return array{ip: list<string>, useragent: list<string>, url: list<string>, asn: list<string>, country: list<string>}
	 */
	public static function empty(): array
	{
		$out = [];
		foreach (self::SECTIONS as $section)
		{
			$out[$section] = [];
		}

		return $out;
	}

	/**
	 * Parse a whitelist INI file into the canonical shape.
	 *
	 * Unknown sections are ignored, non-string entries are skipped, and
	 * a missing or malformed file yields an empty whitelist.
	 *
	 * @return array{ip: list<string>, useragent: list<string>, url: list<string>, asn: list<string>, country: list<string>}
	 */
	public static function from_ini_file(string $file): array
	{
		$whitelist = self::empty();

		// Use @ to suppress the warning when the file doesn't exist.
		$parsed = @parse_ini_file($file, true, INI_SCANNER_TYPED);

		// parse_ini_file returns false on failure (missing file, parse error).
		if ($parsed === false)
		{
			return $whitelist;
		}

		foreach ($parsed as $section => $entries)
		{
			if (!is_string($section) || !in_array($section, self::SECTIONS, true))
			{
				continue;
			}
			if (!is_array($entries))
			{
				continue;
			}
			foreach ($entries as $entry)
			{
				if (is_string($entry))
				{
					$whitelist[$section][] = $entry;
				}
			}
		}

		return $whitelist;
	}
}
