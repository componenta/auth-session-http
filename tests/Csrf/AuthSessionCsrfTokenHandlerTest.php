<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests\Csrf;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Denied\RateLimited;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfMiddleware;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenHandler;
use Componenta\Auth\Session\Http\SessionDeniedResponseFactory;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\Uuid;
use Componenta\Identity\UuidInterface;
use DateTimeImmutable;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class AuthSessionCsrfTokenHandlerTest extends TestCase
{
    private const string KEY = 'example-csrf-secret-for-tests-only';

    public function testTokenIsPrivateJsonAndWorksOnlyForTheIssuingSessionGeneration(): void
    {
        $handler = self::handler();
        $request = self::request(1);
        $response = $handler->handle($request);

        self::assertSame(200, $response->getStatusCode());
        self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
        $body = json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR);
        self::assertIsArray($body);
        self::assertSame(['token'], array_keys($body));
        $token = $body['token'];
        self::assertIsString($token);
        self::assertMatchesRegularExpression('/\A[A-Za-z0-9_-]{43}\z/', $token);

        $csrf = new AuthSessionCsrfMiddleware(new Psr17Factory(), self::KEY);
        $next = $this->createStub(RequestHandlerInterface::class);
        $next->method('handle')->willReturn(new Response(204));
        $write = static fn(ServerRequestInterface $r): ServerRequestInterface => $r
            ->withMethod('POST')->withHeader('Origin', 'https://example.test')->withHeader('X-CSRF-Token', $token);
        self::assertSame(204, $csrf->process($write($request), $next)->getStatusCode());

        $rotated = self::request(2);
        self::assertSame(403, $csrf->process($write($rotated), $next)->getStatusCode());
        self::assertNotSame((string) $response->getBody(), (string) $handler->handle($rotated)->getBody());
    }

    public function testMissingOrMismatchedSessionAndActorGetTheConfiguredChallenge(): void
    {
        $handler = self::handler();
        $request = self::request(1);
        $other = self::actor('018f6d5d-3f7a-7a9b-8c2f-123456789abe');
        foreach ([
            $request->withoutAttribute(AuthSession::class),
            $request->withAttribute(AuthSession::class, 'untrusted'),
            $request->withoutAttribute(IdentityInterface::class),
            $request->withAttribute(IdentityInterface::class, $other),
        ] as $invalid) {
            $response = $handler->handle($invalid);
            self::assertSame(401, $response->getStatusCode());
            self::assertSame('Session realm="admin"', $response->getHeaderLine('WWW-Authenticate'));
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
            self::assertSame('{"error":{"code":"authentication_required"}}', (string) $response->getBody());
        }
    }

    public function testAnExistingRefusalTakesPrecedenceOverSessionAttributes(): void
    {
        $request = self::request(1)->withAttribute(DeniedReasonInterface::class, new RateLimited(30));
        $response = self::handler()->handle($request);

        self::assertSame(429, $response->getStatusCode());
        self::assertSame('30', $response->getHeaderLine('Retry-After'));
        self::assertFalse($response->hasHeader('WWW-Authenticate'));
        self::assertSame('{"error":"rate_limited"}', (string) $response->getBody());
    }

    public function testServerKeyIsValidatedBeforeServingRequestsAndRedactedFromDebugOutput(): void
    {
        self::assertStringNotContainsString(self::KEY, print_r(self::handler(), true));
        $this->expectException(InvalidArgumentException::class);
        self::handler(str_repeat('k', 31));
    }

    private static function handler(string $key = self::KEY): RequestHandlerInterface
    {
        $responses = new Psr17Factory();

        return new AuthSessionCsrfTokenHandler(
            $responses,
            $key,
            new SessionDeniedResponseFactory($responses, new AuthenticationChallenge('Session', ['realm' => 'admin'])),
        );
    }

    private static function actor(string $uuid): IdentityInterface
    {
        return new readonly class(Uuid::fromString($uuid)) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
    }

    private static function request(int $generation): ServerRequestInterface
    {
        $now = new DateTimeImmutable('2030-01-01T00:00:00+00:00');
        $subject = '018f6d5d-3f7a-7a9b-8c2f-123456789abd';
        $session = new AuthSession(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString($subject),
            new AuthenticationEvidence(['password']),
            $generation,
            $now,
            null,
            $now,
            $now->modify('+30 minutes'),
            $now->modify('+8 hours'),
        );

        return (new ServerRequest('GET', 'https://example.test/csrf'))
            ->withAttribute(IdentityInterface::class, self::actor($subject))
            ->withAttribute(AuthSession::class, $session);
    }
}
