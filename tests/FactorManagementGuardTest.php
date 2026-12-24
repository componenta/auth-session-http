<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationAdmission;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\AuthenticationGuardInterface;
use Componenta\Auth\Denied\DeniedReason;
use Componenta\Auth\Session\AssuranceRequirement;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionRegistryInterface;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenManager;
use Componenta\Auth\Session\Http\FactorManagementGuard;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\IdentityInterface;
use Componenta\Identity\IdentityProviderInterface;
use Componenta\Identity\UuidFactory;
use Componenta\Identity\UuidInterface;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class FactorManagementGuardTest extends TestCase
{
    public function testMalformedTrustedOriginIsRejectedDuringConstruction(): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage('must be an explicit HTTP(S) origin.');

        new FactorManagementGuard(
            $this->createStub(AuthSessionRegistryInterface::class),
            new AuthenticationAdmission(
                $this->createStub(IdentityProviderInterface::class),
                $this->createStub(AuthenticationGuardInterface::class),
            ),
            new AssuranceRequirement(requiredMethods: ['password'], maxAge: 300),
            new FrozenClock(1000, 'UTC'),
            new Psr17Factory(),
            str_repeat('k', 32),
            trustedOrigins: ['ftp://console.example.test'],
        );
    }

    public function testTrustedOriginsAreAnOwnedConfigurationSnapshot(): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $uuids = new UuidFactory();
        $identity = new readonly class($uuids->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $session = $this->session($uuids->generate(), $identity->uuid, $clock->now());
        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($session);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $admission = $this->createStub(AuthenticationGuardInterface::class);
        $admission->method('check')->willReturn(null);
        $origin = 'https://console.example.test';
        $key = str_repeat('k', 32);
        $guard = new FactorManagementGuard(
            $registry,
            new AuthenticationAdmission($identities, $admission),
            new AssuranceRequirement(requiredMethods: ['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            $key,
            trustedOrigins: [&$origin],
        );
        $origin = 'https://other.example.test';
        $request = (new ServerRequest('POST', 'https://example.test/factors'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $session)
            ->withHeader('Origin', 'https://console.example.test')
            ->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($session, $key))->generate());

        self::assertSame(403, $guard->check($request->withHeader('Origin', $origin))?->getStatusCode());
        self::assertNull($guard->check($request));
    }

    #[DataProvider('requests')]
    public function testAuthoritativeSessionFreshnessAdmissionAndCsrf(string $case, ?int $status): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $uuid = new UuidFactory();
        $subject = $uuid->generate();
        $identity = new readonly class($subject) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $now = $clock->now();
        $observed = $this->session($uuid->generate(), $subject, $now->modify('-60 seconds'));
        $current = match ($case) {
            'revoked' => null,
            'stale', 'forged-fresh-attribute' => $this->session($observed->uuid, $subject, $now->modify('-600 seconds')),
            'future' => $this->session($observed->uuid, $subject, $now->modify('+10 seconds')),
            'rotated' => $this->session($observed->uuid, $subject, $now->modify('-60 seconds'), 2),
            'remembered-only' => $this->session($observed->uuid, $subject, $now->modify('-60 seconds'), 1, 'remember_me'),
            'wrong-subject' => $this->session($observed->uuid, $uuid->generate(), $now->modify('-60 seconds')),
            default => $observed,
        };

        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($current);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $admissionGuard = $this->createStub(AuthenticationGuardInterface::class);
        $admissionGuard->method('check')->willReturn($case === 'disabled' ? new DeniedReason('user_disabled') : null);

        $key = str_repeat('k', 32);
        $guard = new FactorManagementGuard(
            $registry,
            new AuthenticationAdmission($identities, $admissionGuard),
            new AssuranceRequirement(requiredMethods: ['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            $key,
        );

        $request = (new ServerRequest($case === 'get' ? 'GET' : 'POST', 'https://example.test/factors'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $observed)
            ->withHeader('Origin', 'https://example.test')
            ->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($observed, $key))->generate());

        if ($case === 'no-csrf') {
            $request = $request->withoutHeader('X-CSRF-Token');
        }

        if ($case === 'foreign-origin') {
            $request = $request->withHeader('Origin', 'https://attacker.test');
        }

        if ($case === 'missing-origin') {
            $request = $request->withoutHeader('Origin');
        }

        if ($case === 'no-session') {
            $request = $request->withoutAttribute(AuthSession::class);
        }

        if ($case === 'no-identity') {
            $request = $request->withoutAttribute(IdentityInterface::class);
        }

        $result = $guard->check($request);

        self::assertSame($status, $result?->getStatusCode());

        if ($result !== null) {
            self::assertStringContainsString('no-store', $result->getHeaderLine('Cache-Control'));
        }
    }

    /**
     * @return iterable<string, array{string, ?int}>
     */
    public static function requests(): iterable
    {
        yield 'allowed' => ['allowed', null];

        foreach (['stale', 'future', 'forged-fresh-attribute', 'remembered-only', 'no-csrf', 'foreign-origin', 'missing-origin', 'disabled'] as $case) {
            yield $case => [$case, 403];
        }

        foreach (['revoked', 'rotated', 'wrong-subject', 'no-session', 'no-identity'] as $case) {
            yield $case => [$case, 401];
        }

        yield 'get' => ['get', 405];
    }

    #[DataProvider('invalidAssuranceRequirements')]
    public function testUnboundedOrUnspecifiedAssuranceIsNotAccepted(AssuranceRequirement $requirement): void
    {
        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $admission = new AuthenticationAdmission(
            $this->createStub(IdentityProviderInterface::class),
            $this->createStub(AuthenticationGuardInterface::class),
        );

        $this->expectException(InvalidArgumentException::class);

        new FactorManagementGuard(
            $registry,
            $admission,
            $requirement,
            new FrozenClock(1000, 'UTC'),
            new Psr17Factory(),
            str_repeat('k', 32),
        );
    }

    /**
     * @return iterable<string, array{AssuranceRequirement}>
     */
    public static function invalidAssuranceRequirements(): iterable
    {
        yield 'unbounded' => [new AssuranceRequirement()];
        yield 'missing methods' => [new AssuranceRequirement(maxAge: 300)];
        yield 'exceeds freshness limit' => [new AssuranceRequirement(['password'], maxAge: 601)];
    }

    #[DataProvider('validAssuranceBoundaries')]
    public function testAssuranceAndCsrfKeyBoundaryValuesAreAccepted(
        int $maxAge,
        int $keyLength,
    ): void {
        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $admission = new AuthenticationAdmission(
            $this->createStub(IdentityProviderInterface::class),
            $this->createStub(AuthenticationGuardInterface::class),
        );

        $guard = new FactorManagementGuard(
            $registry,
            $admission,
            new AssuranceRequirement(['password'], maxAge: $maxAge),
            new FrozenClock(1000, 'UTC'),
            new Psr17Factory(),
            str_repeat('k', $keyLength),
        );

        self::assertSame(
            ['csrfKey' => '[REDACTED]'],
            $guard->__debugInfo(),
        );
    }

    /**
     * @return iterable<string, array{int, int}>
     */
    public static function validAssuranceBoundaries(): iterable
    {
        yield 'minimum assurance and key' => [1, 32];
        yield 'maximum assurance and key' => [600, 4096];
    }

    #[DataProvider('invalidGuardConfiguration')]
    public function testInvalidGuardConfigurationIsRejected(
        AssuranceRequirement $requirement,
        int $keyLength,
    ): void {
        $this->expectException(InvalidArgumentException::class);
        if ($keyLength < 32 || $keyLength > 4096) {
            $this->expectExceptionMessage('Auth-session CSRF key must contain between 32 and 4096 bytes.');
        }

        new FactorManagementGuard(
            $this->createStub(AuthSessionRegistryInterface::class),
            new AuthenticationAdmission(
                $this->createStub(IdentityProviderInterface::class),
                $this->createStub(AuthenticationGuardInterface::class),
            ),
            $requirement,
            new FrozenClock(1000, 'UTC'),
            new Psr17Factory(),
            str_repeat('k', $keyLength),
        );
    }

    /**
     * @return iterable<string, array{AssuranceRequirement, int}>
     */
    public static function invalidGuardConfiguration(): iterable
    {
        yield 'zero freshness' => [new AssuranceRequirement(['password'], maxAge: 0), 32];
        yield 'freshness above maximum' => [new AssuranceRequirement(['password'], maxAge: 601), 32];
        yield 'key below minimum' => [new AssuranceRequirement(['password'], maxAge: 300), 31];
        yield 'key above maximum' => [new AssuranceRequirement(['password'], maxAge: 300), 4097];
    }

    #[DataProvider('authoritativeSessionMismatchCases')]
    public function testAuthoritativeSessionMismatchFailsClosed(string $case): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $uuid = new UuidFactory();
        $subject = $uuid->generate();
        $otherSubject = $uuid->generate();
        $sessionId = $uuid->generate();
        $now = $clock->now();

        $observedSubject = $case === 'observed-subject-mismatch' ? $otherSubject : $subject;
        $identitySubject = $case === 'identity-mismatch' ? $otherSubject : $subject;
        $currentId = $case === 'uuid-mismatch' ? $uuid->generate() : $sessionId;

        $observed = $this->session($sessionId, $observedSubject, $now->modify('-60 seconds'));
        $current = $this->session(
            $currentId,
            $subject,
            $now->modify('-60 seconds'),
            idleExpiresAt: $case === 'idle-expired' ? $now : $now->modify('+1 hour'),
            absoluteExpiresAt: $now->modify('+8 hours'),
        );

        $identity = new readonly class($identitySubject) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };

        $registry = $this->createStub(AuthSessionRegistryInterface::class);
        $registry->method('find')->willReturn($current);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $admission = new AuthenticationAdmission(
            $identities,
            $this->createStub(AuthenticationGuardInterface::class),
        );

        $key = str_repeat('k', 32);
        $guard = new FactorManagementGuard(
            $registry,
            $admission,
            new AssuranceRequirement(['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            $key,
        );
        $request = (new ServerRequest('POST', 'https://example.test/factors'))
            ->withAttribute(IdentityInterface::class, $identity)
            ->withAttribute(AuthSession::class, $observed)
            ->withHeader('Origin', 'https://example.test')
            ->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($observed, $key))->generate());

        $response = $guard->check($request);

        self::assertNotNull($response);
        self::assertSame(401, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    /**
     * @return iterable<string, array{string}>
     */
    public static function authoritativeSessionMismatchCases(): iterable
    {
        yield 'uuid mismatch' => ['uuid-mismatch'];
        yield 'identity mismatch' => ['identity-mismatch'];
        yield 'observed subject mismatch' => ['observed-subject-mismatch'];
        yield 'idle expiry boundary' => ['idle-expired'];
    }

    /** @return iterable<string, array{string, int, ?int}> */
    public static function lateAdmissionCases(): iterable
    {
        yield 'fresh proof at its age boundary' => ['unchanged', 300, null];
        yield 'proof expires during admission' => ['unchanged', 301, 403];
        yield 'session expires during admission' => ['unchanged', 3600, 401];
        yield 'session revoked during admission' => ['revoked', 1, 401];
        yield 'session rotated during admission' => ['rotated', 1, 401];
    }

    #[DataProvider('lateAdmissionCases')]
    public function testFactorMutationRequiresCurrentSessionAndFreshProofAfterAdmission(
        string $state,
        int $delay,
        ?int $status,
    ): void {
        $clock = new FrozenClock('2030-01-01T00:00:00Z', 'UTC');
        $uuids = new UuidFactory();
        $identity = new readonly class($uuids->generate()) implements IdentityInterface {
            public function __construct(public UuidInterface $uuid) {}
        };
        $session = $this->session($uuids->generate(), $identity->uuid, $clock->now());
        $latest = match ($state) {
            'revoked' => null,
            'rotated' => $this->session($session->uuid, $identity->uuid, $clock->now(), 2),
            default => $session,
        };
        $registry = $this->createMock(AuthSessionRegistryInterface::class);
        $registry->expects(self::exactly(2))->method('find')->with($session->uuid)->willReturn($session, $latest);
        $identities = $this->createStub(IdentityProviderInterface::class);
        $identities->method('findByUuid')->willReturn($identity);
        $admission = $this->createMock(AuthenticationGuardInterface::class);
        $admission->expects(self::once())->method('check')->willReturnCallback(
            static function () use ($clock, $delay): null {
                $clock->advance(sprintf('+%d seconds', $delay));
                return null;
            },
        );
        $key = str_repeat('k', 32);
        $guard = new FactorManagementGuard(
            $registry,
            new AuthenticationAdmission($identities, $admission),
            new AssuranceRequirement(['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            $key,
        );
        $request = (new ServerRequest('POST', 'https://example.test/factors'))
            ->withAttribute(AuthSession::class, $session)
            ->withAttribute(IdentityInterface::class, $identity)
            ->withHeader('Origin', 'https://example.test')
            ->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($session, $key))->generate());

        $response = $guard->check($request);
        self::assertSame($status, $response?->getStatusCode());
        if ($response !== null) {
            self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        }
    }

    public function testLowercasePostIsNotStandardPost(): void
    {
        $clock = new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC');
        $guard = new FactorManagementGuard(
            $this->createStub(AuthSessionRegistryInterface::class),
            new AuthenticationAdmission(
                $this->createStub(IdentityProviderInterface::class),
                $this->createStub(AuthenticationGuardInterface::class),
            ),
            new AssuranceRequirement(['password'], maxAge: 300),
            $clock,
            new Psr17Factory(),
            str_repeat('k', 32),
        );

        $response = $guard->check(new ServerRequest('post', 'https://example.test/factors'));

        self::assertNotNull($response);
        self::assertSame(405, $response->getStatusCode());
        self::assertSame('POST', $response->getHeaderLine('Allow'));
    }

    private function session(
        UuidInterface $id,
        UuidInterface $subject,
        \DateTimeImmutable $at,
        int $generation = 1,
        string $method = 'password',
        ?\DateTimeImmutable $idleExpiresAt = null,
        ?\DateTimeImmutable $absoluteExpiresAt = null,
    ): AuthSession {
        return new AuthSession(
            $id,
            $subject,
            new AuthenticationEvidence([$method]),
            $generation,
            $at,
            null,
            $at,
            $idleExpiresAt ?? $at->modify('+1 hour'),
            $absoluteExpiresAt ?? $at->modify('+8 hours'),
        );
    }
}
