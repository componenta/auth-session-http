<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Http\DeniedResponseFactory;
use Componenta\Auth\Session\AssuranceRequirement;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\Http\RequireSessionAssuranceMiddleware;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Clock\ClockInterface;
use Psr\Http\Server\RequestHandlerInterface;

final class RequireSessionAssuranceMiddlewareTest extends TestCase
{
    public function testPassesTheOriginalRequestAtTheFreshnessBoundary(): void
    {
        $now = new DateTimeImmutable('2030-01-01T00:01:00Z');
        $session = self::session($now->modify('-60 seconds'), 'webauthn');
        $request = (new ServerRequest('GET', '/account'))->withAttribute(AuthSession::class, $session);
        $response = new Response(204);
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->with(self::identicalTo($request))->willReturn($response);

        self::assertSame($response, $this->middleware($now)->process($request, $handler));
    }

    /** @return iterable<string, array{int|null, string}> */
    public static function insufficientSessions(): iterable
    {
        yield 'no typed session' => [null, 'webauthn'];
        yield 'stale proof' => [61, 'webauthn'];
        yield 'wrong factor' => [1, 'password'];
    }

    #[DataProvider('insufficientSessions')]
    public function testDeniesBeforeCallingTheNextHandler(?int $age, string $method): void
    {
        $now = new DateTimeImmutable('2030-01-01T00:01:00Z');
        $request = (new ServerRequest('GET', '/account'))->withAttribute(
            AuthSession::class,
            $age === null ? 'untyped session' : self::session($now->modify(sprintf('-%d seconds', $age)), $method),
        );
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $response = $this->middleware($now)->process($request, $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame(
            ['error' => 'insufficient_assurance'],
            json_decode((string) $response->getBody(), true, flags: JSON_THROW_ON_ERROR),
        );
    }

    private function middleware(DateTimeImmutable $now): RequireSessionAssuranceMiddleware
    {
        $clock = $this->createStub(ClockInterface::class);
        $clock->method('now')->willReturn($now);

        return new RequireSessionAssuranceMiddleware(
            new AssuranceRequirement(requiredMethods: ['webauthn'], maxAge: 60),
            $clock,
            new DeniedResponseFactory(new Psr17Factory(), ['insufficient_assurance' => 403]),
        );
    }

    private static function session(DateTimeImmutable $authenticatedAt, string $method): AuthSession
    {
        return new AuthSession(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            new AuthenticationEvidence([$method]),
            1,
            $authenticatedAt,
            null,
            $authenticatedAt,
            $authenticatedAt->modify('+30 minutes'),
            $authenticatedAt->modify('+8 hours'),
        );
    }
}
