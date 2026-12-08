<?php

declare(strict_types=1);

namespace BadBehaviour\Tests\Unit\Challenge;

use BadBehaviour\Adapter\GenericAdapter;
use BadBehaviour\Challenge\BuiltinChallenge;
use BadBehaviour\Configuration;
use BadBehaviour\Core\Interfaces\AdapterInterface;
use BadBehaviour\Util\RequestPackage;
use PHPUnit\Framework\Attributes\AllowMockObjectsWithoutExpectations;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\MockObject\MockObject;

/**
 * Tests for BuiltinChallenge.
 *
 * BuiltinChallenge reads the $_SERVER / $_GET / $_POST superglobals
 * during render() and verify(), so every test sets and restores the
 * superglobals explicitly.
 */
#[AllowMockObjectsWithoutExpectations]
class BuiltinChallengeTest extends TestCase
{
	private BuiltinChallenge $challenge;

	private AdapterInterface&MockObject $adapter;

	/**
	 * Stateful adapter used by the tests that drive the token lifecycle
	 * end to end (issue → verify → consume).
	 */
	private GenericAdapter $stateful_adapter;

	/**
	 * Challenge bound to the stateful adapter.
	 */
	private BuiltinChallenge $stateful_challenge;

	private Configuration $config;

	/** @var array<string, mixed> */
	private array $server_backup;

	/** @var array<string, mixed> */
	private array $get_backup;

	/** @var array<string, mixed> */
	private array $post_backup;

	protected function setUp(): void
	{
		$this->server_backup = $_SERVER;
		$this->get_backup = $_GET;
		$this->post_backup = $_POST;

		$this->adapter = $this->createMock(AdapterInterface::class);
		$this->config = new Configuration(logging: false);
		$this->stateful_adapter = new GenericAdapter();
		$this->challenge = new BuiltinChallenge($this->config, $this->adapter);
		$this->stateful_challenge = new BuiltinChallenge($this->config, $this->stateful_adapter);

		// Ensure REMOTE_ADDR is set for tests — it is the client IP the
		// challenge token is bound to.
		$_SERVER['REMOTE_ADDR'] = '198.51.100.42';
		$_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 (test browser)';
		$_GET = [];
		$_POST = [];
	}

	protected function tearDown(): void
	{
		$_SERVER = $this->server_backup;
		$_GET = $this->get_backup;
		$_POST = $this->post_backup;
	}

	// ====================================================================
	// Constructor
	// ====================================================================

	public function test_constructor_accepts_explicit_adapter(): void
	{
		$challenge = new BuiltinChallenge($this->config, $this->adapter);

		$this->assertInstanceOf(BuiltinChallenge::class, $challenge);
	}

	public function test_constructor_defaults_to_generic_adapter(): void
	{
		$challenge = new BuiltinChallenge($this->config);

		$this->assertInstanceOf(BuiltinChallenge::class, $challenge);
	}

	// ====================================================================
	// verify()
	// ====================================================================

	public function test_verify_without_token(): void
	{
		$package = $this->make_package();

		$result = $this->challenge->verify($package);
		$this->assertFalse($result);
	}

	public function test_verify_with_valid_token(): void
	{
		$this->adapter->expects($this->once())
			->method('get_counter')
			->willReturn(1);
		$this->adapter->expects($this->once())
			->method('delete')
			->willReturn(true);

		$package = $this->make_package([
			'bb_challenge_token' => 'valid-token'
		]);

		$result = $this->challenge->verify($package);
		$this->assertTrue($result);
	}

	public function test_verify_with_invalid_token(): void
	{
		$this->adapter->method('get_counter')->willReturn(0);

		$package = $this->make_package([
			'bb_challenge_token' => 'invalid-token'
		]);

		$result = $this->challenge->verify($package);
		$this->assertFalse($result);
	}

	public function test_verify_returns_false_for_unissued_token(): void
	{
		$package = $this->make_package([
			'bb_challenge_token' => 'never_issued_token'
		]);

		$this->assertFalse($this->challenge->verify($package));
	}

	public function test_verify_reads_token_from_request_entity_first(): void
	{
		$token = 'token_in_entity';
		$this->stateful_adapter->increment_counter("challenge:198.51.100.42:{$token}", 300);

		$package = $this->make_package([
			'bb_challenge_token' => $token
		]);

		$this->assertTrue($this->stateful_challenge->verify($package));

		// Token must be single-use (consumed on success).
		$this->assertFalse($this->stateful_challenge->verify($package));
	}

	public function test_verify_reads_token_from_post_when_entity_empty(): void
	{
		$token = 'token_in_post';
		$this->stateful_adapter->increment_counter("challenge:198.51.100.42:{$token}", 300);

		$_POST = [
			'bb_challenge_token' => $token
		];

		$this->assertTrue($this->stateful_challenge->verify($this->make_package()));
	}

	public function test_verify_reads_token_from_get_when_entity_and_post_empty(): void
	{
		$token = 'token_in_get';
		$this->stateful_adapter->increment_counter("challenge:198.51.100.42:{$token}", 300);

		$_GET = [
			'bb_challenge_token' => $token
		];

		$this->assertTrue($this->stateful_challenge->verify($this->make_package()));
	}

	public function test_verify_fails_for_token_issued_for_different_ip(): void
	{
		// Issue token for IP A, then attempt verification from IP B.
		$token = 'ip_bound_token';
		$this->stateful_adapter->increment_counter("challenge:198.51.100.42:{$token}", 300);

		$_POST = [
			'bb_challenge_token' => $token
		];

		$this->assertFalse($this->stateful_challenge->verify($this->make_package(ip: '203.0.113.99')));
	}

	public function test_verify_after_token_consumption_rejects_reuse(): void
	{
		$token = 'single_use_token';
		$this->stateful_adapter->increment_counter("challenge:198.51.100.42:{$token}", 300);

		$package = $this->make_package([
			'bb_challenge_token' => $token
		]);

		// First use consumes the token.
		$this->assertTrue($this->stateful_challenge->verify($package));
		// Second use must fail.
		$this->assertFalse($this->stateful_challenge->verify($package));
	}

	// ====================================================================
	// render()
	// ====================================================================

	public function test_render_contains_form(): void
	{
		$html = $this->challenge->render('/test');

		$this->assertStringContainsString('<form', $html);
		$this->assertStringContainsString('bb_challenge_token', $html);
		$this->assertStringContainsString('action="/test"', $html);
		$this->assertStringContainsString('Security Check', $html);
	}

	public function test_render_mobile_difficulty(): void
	{
		$html = $this->challenge->render('/test');

		$this->assertStringContainsString('difficulty', $html);
		$this->assertStringContainsString('requestAnimationFrame', $html);
	}

	public function test_render_returns_html_containing_form(): void
	{
		$html = $this->challenge->render('/submit');

		$this->assertStringContainsString('<!DOCTYPE html>', $html);
		$this->assertStringContainsString('<form', $html);
		$this->assertStringContainsString('bb_challenge_token', $html);
		$this->assertStringContainsString('/submit', $html);
		$this->assertStringContainsString('Security Check', $html);
	}

	public function test_render_issues_unique_tokens_per_call(): void
	{
		$token_one = $this->extract_token($this->challenge->render('/submit'));
		$token_two = $this->extract_token($this->challenge->render('/submit'));

		$this->assertNotSame($token_one, $token_two, 'Each render() must issue a fresh token');
	}

	public function test_rendered_token_is_accepted_by_verify(): void
	{
		$token = $this->extract_token($this->stateful_challenge->render('/submit'));

		$package = $this->make_package([
			'bb_challenge_token' => $token
		]);

		$this->assertTrue($this->stateful_challenge->verify($package));
	}

	public function test_render_encodes_action_url_in_form(): void
	{
		$html = $this->challenge->render('/path/with?q=1&a=b');

		$this->assertStringContainsString('action="/path/with?q=1&a=b"', $html);
	}

	// ====================================================================
	// Helpers
	// ====================================================================

	/**
	 * Build a request package bound to the test client IP.
	 *
	 * @param array<string, mixed> $entity
	 */
	private function make_package(array $entity = [], string $ip = '198.51.100.42'): RequestPackage
	{
		return new RequestPackage(
			ip: $ip,
			headers: [],
			headers_mixed: [
				'User-Agent' => 'Mozilla/5.0'
			],
			request_method: 'GET',
			request_uri: '/submit',
			server_protocol: 'HTTP/1.1',
			request_entity: $entity,
			user_agent: 'Mozilla/5.0'
		);
	}

	/**
	 * Pull the issued challenge token out of the rendered HTML.
	 */
	private function extract_token(string $html): string
	{
		if (preg_match('/name="bb_challenge_token" value="([^"]+)"/', $html, $matches) !== 1)
		{
			$this->fail('Rendered HTML must contain a challenge token');
		}

		return $matches[1];
	}
}
