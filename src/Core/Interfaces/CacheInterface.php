<?php

declare(strict_types=1);

namespace BadBehaviour\Core\Interfaces;

/**
 * Cache primitives used for rate limiting, DNS memoization and feed storage.
 */
interface CacheInterface
{
	public function get(string $key): mixed;

	public function set(string $key, mixed $value, int $ttl): bool;

	public function delete(string $key): bool;

	public function increment_counter(string $key, int $window): int;

	public function get_counter(string $key): int;

	/**
	 * @return list<string>
	 */
	public function get_set(string $key): array;

	public function add_to_set(string $key, string $value, int $ttl): bool;
}
