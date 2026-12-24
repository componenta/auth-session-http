<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\Http\AuthSessionLogoutHandler;
use Componenta\Auth\Session\Http\LogoutRequestGuard;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Identity\Uuid;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\TestWith;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseFactoryInterface;
use Nyholm\Psr7\Factory\Psr17Factory;

final class AuthSessionLogoutHandlerTest extends TestCase
{
    /** @return iterable<string, array{string}> */
    public static function failures(): iterable
    {
        foreach (['clear', 'session', 'presented', 'both', 'clear-and-presented', 'malformed'] as $mode) {
            yield $mode => [$mode];
        }
    }

    #[DataProvider('failures')]
    public function testLogoutAttemptsIndependentRevocationsAndDoesNotAcknowledgeFailure(string $mode): void
    {
        $session = self::session();
        $credential = SessionCredential::fromBytes(str_repeat('s', 32));
        $state = new CredentialTransportState();
        $transport = new SessionCookieTransport();
        $first = new \RuntimeException('Synthetic cleanup failure.');
        $second = new \RuntimeException('Synthetic revocation failure.');
        $discarded = 0;
        $state->queue($transport, new \Componenta\Auth\Session\Http\SessionCredentialPayload($credential));
        $state->onDiscard(static function () use (&$discarded, $mode, $first): void {
            ++$discarded;
            if (in_array($mode, ['clear', 'both', 'clear-and-presented'], true)) {
                throw $first;
            }
        });
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $revoke = $sessions->expects(self::once())->method('revoke')
            ->with($session->uuid, RevocationReason::Logout);
        if ($mode === 'session' || $mode === 'both') {
            $revoke->willThrowException($second);
        }
        $presented = $sessions->expects($mode === 'malformed' ? self::never() : self::once())
            ->method('revokePresentedCredential');
        if ($mode !== 'malformed') {
            $presented->with(self::callback(
                static fn(SessionCredential $value): bool => $value->toString() === $credential->toString(),
            ), RevocationReason::Logout);
            if ($mode === 'presented' || $mode === 'clear-and-presented') {
                $presented->willThrowException($second);
            }
        }
        $responses = $this->createMock(ResponseFactoryInterface::class);
        $responses->expects(self::never())->method('createResponse');
        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Origin', 'https://example.test')
            ->withAttribute(AuthSession::class, $session)
            ->withAttribute(CredentialTransportState::class, $state)
            ->withCookieParams([$transport->name => $credential->toString()]);
        if ($mode === 'malformed') {
            // A valid parsed parameter must never override ambiguous wire fields.
            $request = $request->withHeader('Cookie', $transport->name . '=one; ' . $transport->name . '=two');
        }

        $caught = null;
        try {
            (new AuthSessionLogoutHandler($transport, $sessions, $responses))->handle($request);
        } catch (\Throwable $exception) {
            $caught = $exception;
        }

        self::assertSame(1, $discarded);
        self::assertTrue($state->cleared);
        if ($mode === 'malformed') {
            self::assertInstanceOf(InvalidPayloadException::class, $caught);
            self::assertSame($transport->name, $caught->field);
        } else {
            self::assertSame(in_array($mode, ['clear', 'both', 'clear-and-presented'], true) ? $first : $second, $caught);
        }
    }

    public function testSuccessfulLogoutStillRevokesBothPathsAndClearsCookie(): void
    {
        $session = self::session();
        $credential = SessionCredential::fromBytes(str_repeat('s', 32));
        $transport = new SessionCookieTransport();
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())->method('revoke')->with($session->uuid, RevocationReason::Logout);
        $sessions->expects(self::once())->method('revokePresentedCredential')->with(
            self::callback(static fn(SessionCredential $value): bool => $value->toString() === $credential->toString()),
            RevocationReason::Logout,
        );
        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Referer', 'https://example.test/account')
            ->withAttribute(AuthSession::class, $session)
            ->withCookieParams([$transport->name => $credential->toString()]);

        $response = (new AuthSessionLogoutHandler($transport, $sessions, new Psr17Factory()))->handle($request);

        self::assertSame(204, $response->getStatusCode());
        self::assertStringContainsString('Max-Age=0', $response->getHeaderLine('Set-Cookie'));
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testLogoutRequiresPostBeforeRevocation(): void
    {
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::never())->method('revoke');
        $sessions->expects(self::never())->method('revokePresentedCredential');
        $handler = new AuthSessionLogoutHandler(new SessionCookieTransport(), $sessions, new Psr17Factory());

        $response = $handler->handle(new ServerRequest('GET', 'https://example.test/logout'));

        self::assertSame(405, $response->getStatusCode());
        self::assertSame('POST', $response->getHeaderLine('Allow'));
        self::assertFalse($response->hasHeader('Set-Cookie'));
    }

    #[TestWith(['null'])]
    #[TestWith(['https://public.example.test/logout'])]
    public function testRejectsAnOpaqueOrMalformedLogoutTarget(string $target): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new LogoutRequestGuard(new Psr17Factory(), $target);
    }

    public function testConfiguredPublicOriginTakesPrecedenceOverTheInternalRequestUri(): void
    {
        $responses = new Psr17Factory();
        $handler = new AuthSessionLogoutHandler(
            new SessionCookieTransport(),
            $this->createStub(AuthSessionManagerInterface::class),
            $responses,
            new LogoutRequestGuard($responses, 'https://public.example.test'),
        );
        $request = new ServerRequest('POST', 'http://internal.test/logout');

        $accepted = $handler->handle($request->withHeader('Origin', 'https://public.example.test'));
        $refused = $handler->handle($request->withHeader('Origin', 'http://internal.test'));

        self::assertSame(204, $accepted->getStatusCode());
        self::assertSame(403, $refused->getStatusCode());
        self::assertFalse($refused->hasHeader('Set-Cookie'));
    }

    #[TestWith(['/logout', 'https://public.example.test'])]
    #[TestWith(['https://public.example.test/logout', null])]
    public function testRequiresBothSourceAndTargetOrigin(string $uri, ?string $origin): void
    {
        $request = new ServerRequest('POST', $uri);
        if ($origin !== null) {
            $request = $request->withHeader('Origin', $origin);
        }

        $refusal = (new LogoutRequestGuard(new Psr17Factory()))->check($request);

        self::assertSame(403, $refusal?->getStatusCode());
    }

    private static function session(): AuthSession
    {
        $now = new \DateTimeImmutable('2030-01-01T00:00:00Z');
        return new AuthSession(
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abc'),
            Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
            new AuthenticationEvidence(['password']),
            1, $now, null, $now, $now->modify('+30 minutes'), $now->modify('+8 hours'),
        );
    }
}
