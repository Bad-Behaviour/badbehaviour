<?php

/**
 * PHPStan-only stubs for the MediaWiki classes BadBehaviour talks to.
 *
 * These classes only exist inside a MediaWiki installation, so they are
 * unavailable when the library is analysed standalone. The declarations
 * below describe the (small) subset of the MediaWiki API that
 * MediaWikiAdapter uses; they are scanned by PHPStan via `scanFiles`
 * and are never loaded at runtime.
 *
 * @see \BadBehaviour\Adapter\MediaWikiAdapter
 */

declare(strict_types=1);

namespace MediaWiki
{

	/**
	 * Service locator for MediaWiki's core services.
	 */
	class MediaWikiServices
	{
		public static function getInstance(): self
		{
			throw new \RuntimeException('stub');
		}

		/**
		 * The wiki's main object cache (WANObjectCache).
		 */
		public function getMainWANObjectCache(): WANObjectCache
		{
			throw new \RuntimeException('stub');
		}
	}

	/**
	 * MediaWiki's main object cache.
	 */
	class WANObjectCache
	{
		/**
		 * @return mixed False when the key is absent.
		 */
		public function get(string $key): mixed
		{
			throw new \RuntimeException('stub');
		}

		public function set(string $key, mixed $value, int $ttl = 0): bool
		{
			throw new \RuntimeException('stub');
		}

		public function delete(string $key): bool
		{
			throw new \RuntimeException('stub');
		}
	}
}

namespace MediaWiki\Logger
{

	/**
	 * Factory for MediaWiki's PSR-3 style loggers.
	 */
	class LoggerFactory
	{
		public static function getInstance(string $channel): Logger
		{
			throw new \RuntimeException('stub');
		}
	}

	/**
	 * A MediaWiki logger channel.
	 *
	 * Log levels are reached dynamically (`$logger->error(...)`), so
	 * the class exposes a magic __call() rather than one method per
	 * level.
	 */
	class Logger
	{
		/**
		 * @param array<mixed> $arguments
		 */
		public function __call(string $name, array $arguments): void
		{
			throw new \RuntimeException('stub');
		}
	}
}

namespace
{

	/**
	 * MediaWiki's database query exception.
	 */
	class DBQueryError extends \RuntimeException
	{
	}
}
