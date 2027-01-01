<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Denied\RateLimited;
use Componenta\Auth\Denied\Unauthorized;
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Http\Middleware\RequireAuthenticationMiddleware;
use Componenta\Auth\Session\Denied\InsufficientAssurance;
use Componenta\Auth\Session\Http\SessionDeniedResponseFactory;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Server\RequestHandlerInterface;

final class SessionDeniedResponseFactoryTest extends TestCase
{
    public function testDefaultFallbackKeepsThrottlingAndAssuranceSeparateFromSignIn(): void
    {
        $factory = new SessionDeniedResponseFactory(new Psr17Factory(), new AuthenticationChallenge('Session'));

        $limited = $factory->create(new RateLimited(18));
        self::assertSame(429, $limited->getStatusCode());
        self::assertSame('18', $limited->getHeaderLine('Retry-After'));
        self::assertSame('{"error":"rate_limited"}', (string) $limited->getBody());
        self::assertFalse($limited->hasHeader('WWW-Authenticate'));

        $assurance = $factory->create(new InsufficientAssurance());
        self::assertSame(403, $assurance->getStatusCode());
        self::assertSame('{"error":"insufficient_assurance"}', (string) $assurance->getBody());
        self::assertFalse($assurance->hasHeader('WWW-Authenticate'));
    }

    public function testProtectedRoutesChallengeOnlyAbsentOrUnusableSessionsAndPreserveCustomRefusals(): void
    {
        $reason = new InsufficientAssurance();
        $stepUp = new Response(403, ['Cache-Control' => 'no-store'], 'step-up');
        $fallback = $this->createMock(DeniedResponseFactoryInterface::class);
        $fallback->expects(self::once())->method('create')->with(self::identicalTo($reason))->willReturn($stepUp);
        $factory = new SessionDeniedResponseFactory(new Psr17Factory(), new AuthenticationChallenge('Session'), $fallback);
        $middleware = new RequireAuthenticationMiddleware($factory);
        $next = $this->createMock(RequestHandlerInterface::class);
        $next->expects(self::never())->method('handle');

        $response = $middleware->process(new ServerRequest('GET', '/account'), $next);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame(['Session'], $response->getHeader('WWW-Authenticate'));
        self::assertSame(401, $factory->create(new InvalidCredentials())->getStatusCode());
        self::assertSame($stepUp, $factory->create($reason));
    }

    public function testMissingAndUnusableSessionsShareOnePublicChallenge(): void
    {
        $factory = new SessionDeniedResponseFactory(
            new Psr17Factory(),
            new AuthenticationChallenge('Session', ['realm' => 'orders']),
        );

        foreach ([new Unauthorized(), new InvalidCredentials(['private' => 'revoked'])] as $reason) {
            $response = $factory->create($reason);
            self::assertSame(401, $response->getStatusCode());
            self::assertSame(['Session realm="orders"'], $response->getHeader('WWW-Authenticate'));
            self::assertSame('{"error":{"code":"authentication_required"}}', (string) $response->getBody());
            self::assertSame('application/json', $response->getHeaderLine('Content-Type'));
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
            self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
            self::assertFalse($response->hasHeader('Set-Cookie'));
        }
    }
}
