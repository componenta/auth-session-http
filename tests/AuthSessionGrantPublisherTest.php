<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\Http\ReplacingPayloadStorage;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\Http\AuthSessionGrantPublisher;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Auth\Session\Http\SessionCredentialPayload;
use Componenta\Auth\Session\RevocationReason;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\MockObject\MockObject;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use RuntimeException;

final class AuthSessionGrantPublisherTest extends TestCase
{
    #[DataProvider('publicationStorages')]
    public function testLatestGrantFollowsPendingRestoreWithoutRevokingTheSession(bool $replacing): void
    {
        $restored = self::grant(1);
        $reauthenticated = self::grant(2);
        $sessions = $this->currentManager($reauthenticated, 2);
        $sessions->expects(self::never())->method('revokeGrant');
        $transport = new SessionCookieTransport();
        $state = new CredentialTransportState();
        $state->onDiscard(static function () use ($sessions, $restored): void {
            $sessions->revokeGrant($restored, RevocationReason::SecurityEvent);
        });
        $state->queue($transport, new SessionCredentialPayload($restored->credential));
        $request = (new ServerRequest('POST', 'https://example.test/reauthenticate'))
            ->withAttribute(CredentialTransportState::class, $state);
        $response = new Response(204);
        $publisher = new AuthSessionGrantPublisher(
            $sessions,
            $replacing ? new ReplacingPayloadStorage($transport) : $transport,
        );

        $pending = $publisher->publish($request, $response, $reauthenticated);
        $published = $state->apply($request, $pending);

        self::assertStringStartsWith(
            '__Host-auth_session=' . $reauthenticated->credential->toString() . ';',
            $published->getHeaderLine('Set-Cookie'),
        );
        self::assertCount(1, $published->getHeader('Set-Cookie'));
        self::assertSame('no-store', $published->getHeaderLine('Cache-Control'));
        self::assertSame($response, $pending);
    }

    /** @return iterable<string, array{bool}> */
    public static function publicationStorages(): iterable
    {
        yield 'session cookie' => [false];
        yield 'replacing session cookie' => [true];
    }

    public function testGrantWithoutTransportStateIsPublishedImmediately(): void
    {
        $grant = self::grant(1);
        $sessions = $this->currentManager($grant, 2);
        $sessions->expects(self::never())->method('revokeGrant');

        $response = (new AuthSessionGrantPublisher($sessions, new SessionCookieTransport()))->publish(
            new ServerRequest('POST', 'https://example.test/login'),
            new Response(204),
            $grant,
        );

        self::assertStringStartsWith(
            '__Host-auth_session=' . $grant->credential->toString() . ';',
            $response->getHeaderLine('Set-Cookie'),
        );
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    #[DataProvider('publicationFailures')]
    public function testFailedPublicationRevokesTheUnpublishedGrant(bool $deferred, string $stage): void
    {
        $grant = self::grant(1);
        $sessions = $this->currentManager($grant);
        $sessions->expects(self::once())->method('revokeGrant')
            ->with($grant, RevocationReason::SecurityEvent);
        $failure = new RuntimeException('Publication failed.');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('remove');
        $response = new Response(204);

        if ($stage === 'store') {
            $storage->expects(self::once())->method('store')->willThrowException($failure);
        } else {
            $failingResponse = $this->createMock(ResponseInterface::class);
            $failingResponse->expects(self::once())->method('withHeader')->willThrowException($failure);
            $storage->expects(self::once())->method('store')->willReturn($failingResponse);
        }

        $request = new ServerRequest('POST', 'https://example.test/login');
        $publisher = new AuthSessionGrantPublisher($sessions, $storage);

        if ($deferred) {
            $state = new CredentialTransportState();
            $request = $request->withAttribute(CredentialTransportState::class, $state);
            $pending = $publisher->publish($request, $response, $grant);
            self::assertSame($response, $pending);

            if ($stage === 'headers') {
                $this->expectException(\Componenta\Auth\Http\Exception\TransportException::class);
                $this->expectExceptionMessage('Could not apply authentication response headers.');
            } else {
                $this->expectExceptionObject($failure);
            }
            $state->apply($request, $pending);
        } else {
            if ($stage === 'headers') {
                $this->expectException(\Componenta\Auth\Http\Exception\TransportException::class);
                $this->expectExceptionMessage('Could not apply authentication response headers.');
            } else {
                $this->expectExceptionObject($failure);
            }
            $publisher->publish($request, $response, $grant);
        }
    }

    /** @return iterable<string, array{bool, string}> */
    public static function publicationFailures(): iterable
    {
        yield 'immediate storage failure' => [false, 'store'];
        yield 'immediate response headers failure' => [false, 'headers'];
        yield 'deferred storage failure' => [true, 'store'];
        yield 'deferred response headers failure' => [true, 'headers'];
    }

    public function testTerminalClearRevokesAndRemovesTheUnpublishedGrant(): void
    {
        $grant = self::grant(1);
        $sessions = $this->currentManager($grant);
        $sessions->expects(self::once())->method('revokeGrant')
            ->with($grant, RevocationReason::SecurityEvent);
        $transport = new SessionCookieTransport();
        $state = new CredentialTransportState();
        $state->clear($transport);
        $request = (new ServerRequest('POST', 'https://example.test/login'))
            ->withAttribute(CredentialTransportState::class, $state);
        $response = new Response(204);

        $pending = (new AuthSessionGrantPublisher($sessions, $transport))->publish($request, $response, $grant);
        $published = $state->apply($request, $pending);

        self::assertSame($response, $pending);
        self::assertStringStartsWith('__Host-auth_session=;', $published->getHeaderLine('Set-Cookie'));
        self::assertStringContainsString('Max-Age=0', $published->getHeaderLine('Set-Cookie'));
        self::assertSame('no-store', $published->getHeaderLine('Cache-Control'));
    }

    public function testSynchronousDiscardFailureIsNotCompensatedAgain(): void
    {
        $grant = self::grant(1);
        $sessions = $this->currentManager($grant);
        $failure = new RuntimeException('Compensation failed.');
        $sessions->expects(self::once())->method('revokeGrant')
            ->with($grant, RevocationReason::SecurityEvent)
            ->willThrowException($failure);
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $state = new CredentialTransportState();
        $state->clear($storage);
        $request = (new ServerRequest('POST', 'https://example.test/login'))
            ->withAttribute(CredentialTransportState::class, $state);

        $this->expectExceptionObject($failure);

        (new AuthSessionGrantPublisher($sessions, $storage))->publish($request, new Response(204), $grant);
    }

    public function testFailedTransportStateLookupRevokesTheUnpublishedGrant(): void
    {
        $grant = self::grant(1);
        $sessions = $this->currentManager($grant);
        $sessions->expects(self::once())->method('revokeGrant')
            ->with($grant, RevocationReason::SecurityEvent);
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $failure = new RuntimeException('Request attribute lookup failed.');
        $request = $this->createMock(ServerRequestInterface::class);
        $request->expects(self::once())->method('getAttribute')
            ->with(CredentialTransportState::class)->willThrowException($failure);

        $this->expectExceptionObject($failure);

        (new AuthSessionGrantPublisher($sessions, $storage))->publish($request, new Response(204), $grant);
    }

    #[DataProvider('transportStates')]
    public function testOutdatedGrantIsRejectedWithoutRevokingTheCurrentSession(bool $deferred): void
    {
        $grant = self::grant(1);
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())->method('isGrantCurrent')->with($grant)->willReturn(false);
        $sessions->expects(self::never())->method('revokeGrant');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $request = new ServerRequest('POST', 'https://example.test/login');

        if ($deferred) {
            $request = $request->withAttribute(CredentialTransportState::class, new CredentialTransportState());
        }

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Authentication-session grant is no longer current.');

        (new AuthSessionGrantPublisher($sessions, $storage))->publish($request, new Response(204), $grant);
    }

    #[DataProvider('transportStates')]
    public function testFailedGrantCurrentCheckCompensatesOnlyThatGrant(bool $deferred): void
    {
        $grant = self::grant(1);
        $failure = new RuntimeException('Current grant lookup failed.');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::once())->method('isGrantCurrent')->with($grant)->willThrowException($failure);
        $sessions->expects(self::once())->method('revokeGrant')->with($grant, RevocationReason::SecurityEvent);
        $sessions->expects(self::never())->method('revoke');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::never())->method('store');
        $request = new ServerRequest('POST', 'https://example.test/login');
        $state = new CredentialTransportState();

        if ($deferred) {
            $request = $request->withAttribute(CredentialTransportState::class, $state);
        }

        try {
            (new AuthSessionGrantPublisher($sessions, $storage))->publish($request, new Response(204), $grant);
            self::fail('The infrastructure failure must propagate.');
        } catch (RuntimeException $exception) {
            self::assertSame($failure, $exception);
        }

        self::assertTrue($state->empty);
    }

    /** @return iterable<string, array{bool, bool}> */
    public static function finalValidationFailures(): iterable
    {
        foreach ([false, true] as $deferred) {
            yield ($deferred ? 'deferred' : 'direct') . ' stale grant' => [$deferred, false];
            yield ($deferred ? 'deferred' : 'direct') . ' lookup failure' => [$deferred, true];
        }
    }

    #[DataProvider('finalValidationFailures')]
    public function testFinalValidationCompensatesGrantAfterResponseWasStaged(bool $deferred, bool $throws): void
    {
        $grant = self::grant(1);
        $publication = new class {
            public bool $staged = false;
        };
        $checks = 0;
        $failure = new RuntimeException('Final grant lookup failed.');
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::exactly(2))->method('isGrantCurrent')->with($grant)
            ->willReturnCallback(static function () use (&$checks, $publication, $throws, $failure): bool {
                if (++$checks === 1) {
                    self::assertFalse($publication->staged);
                    return true;
                }
                self::assertTrue($publication->staged, 'The final check must happen after response preparation.');
                if ($throws) {
                    throw $failure;
                }
                return false;
            });
        $sessions->expects(self::once())->method('revokeGrant')->with($grant, RevocationReason::SecurityEvent);
        $sessions->expects(self::never())->method('revoke');
        $storage = $this->createMock(PayloadStorageInterface::class);
        $storage->expects(self::once())->method('store')->willReturnCallback(
            static function (ServerRequestInterface $request, ResponseInterface $response) use ($publication, $grant): ResponseInterface {
                $publication->staged = true;
                return $response->withHeader('Set-Cookie', '__Host-auth_session=' . $grant->credential->toString());
            },
        );
        $request = new ServerRequest('POST', 'https://example.test/login');
        $state = new CredentialTransportState();
        if ($deferred) {
            $request = $request->withAttribute(CredentialTransportState::class, $state);
        }
        $original = new Response(204);
        $error = null;

        try {
            $response = (new AuthSessionGrantPublisher($sessions, $storage))->publish($request, $original, $grant);
            if ($deferred) {
                self::assertSame($original, $response);
                self::assertSame(1, $checks);
                $state->apply($request, $response);
            }
            self::fail('A failed final assertion must not publish a response.');
        } catch (RuntimeException $exception) {
            $error = $exception;
        }

        self::assertInstanceOf(RuntimeException::class, $error);
        if ($throws) {
            self::assertSame($failure, $error);
        } else {
            self::assertSame('Authentication-session grant is no longer current.', $error->getMessage());
        }
        self::assertFalse($original->hasHeader('Set-Cookie'));
        self::assertTrue($state->empty);
        $state->discardQueued();
    }

    public function testDistinctSessionsAreBothRecheckedWhenSharingAResponse(): void
    {
        $first = self::grant(1);
        $second = self::grant(2, '018f6d5d-3f7a-7a9b-8c2f-123456789abe');
        $primary = new AuthSessionGrantPublisher($this->currentManager($first, 2), new SessionCookieTransport());
        $secondary = new AuthSessionGrantPublisher(
            $this->currentManager($second, 2),
            new SessionCookieTransport('__Host-secondary'),
        );
        $state = new CredentialTransportState();
        $request = (new ServerRequest('POST', 'https://example.test/login'))
            ->withAttribute(CredentialTransportState::class, $state);

        $pending = $primary->publish($request, new Response(204), $first);
        $pending = $secondary->publish($request, $pending, $second);
        $published = $state->apply($request, $pending);

        self::assertCount(2, $published->getHeader('Set-Cookie'));
        self::assertTrue($state->empty);
    }

    public function testOnlyLatestGenerationOfSameSessionIsRecheckedAtCompletion(): void
    {
        $old = self::grant(1);
        $new = self::grant(2);
        $checked = [];
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::exactly(3))->method('isGrantCurrent')->willReturnCallback(
            static function (AuthSessionGrant $grant) use ($old, &$checked): bool {
                $checked[] = $grant->session->credentialGeneration;
                return $grant !== $old || count($checked) === 1;
            },
        );
        $sessions->expects(self::never())->method('revokeGrant');
        $transport = new SessionCookieTransport();
        $publisher = new AuthSessionGrantPublisher($sessions, $transport);
        $state = new CredentialTransportState();
        $request = (new ServerRequest('POST', 'https://example.test/reauthenticate'))
            ->withAttribute(CredentialTransportState::class, $state);
        $original = new Response(204);
        $pending = $publisher->publish($request, $original, $old);
        $pending = $publisher->publish($request, $pending, $new);
        $published = $state->apply($request, $pending);

        self::assertSame([1, 2, 2], $checked);
        self::assertStringStartsWith('__Host-auth_session=' . $new->credential->toString() . ';', $published->getHeaderLine('Set-Cookie'));
        self::assertCount(1, $published->getHeader('Set-Cookie'));
        self::assertTrue($state->empty);
    }

    /** @return iterable<string, array{bool}> */
    public static function transportStates(): iterable
    {
        yield 'without transport owner' => [false];
        yield 'with transport owner' => [true];
    }

    private function currentManager(AuthSessionGrant $grant, int $checks = 1): AuthSessionManagerInterface&MockObject
    {
        $sessions = $this->createMock(AuthSessionManagerInterface::class);
        $sessions->expects(self::exactly($checks))->method('isGrantCurrent')->with($grant)->willReturn(true);

        return $sessions;
    }

    private static function grant(
        int $generation,
        string $uuid = '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
    ): AuthSessionGrant {
        $now = new DateTimeImmutable('2030-01-01T00:00:00+00:00');

        return new AuthSessionGrant(
            new AuthSession(
                uuid: Uuid::fromString($uuid),
                subjectId: Uuid::fromString('018f6d5d-3f7a-7a9b-8c2f-123456789abd'),
                evidence: new AuthenticationEvidence(['password']),
                credentialGeneration: $generation,
                authenticatedAt: $now,
                reauthenticatedAt: null,
                lastActiveAt: $now,
                idleExpiresAt: $now->modify('+30 minutes'),
                absoluteExpiresAt: $now->modify('+8 hours'),
            ),
            SessionCredential::fromString(str_repeat((string) $generation, 43)),
        );
    }
}
