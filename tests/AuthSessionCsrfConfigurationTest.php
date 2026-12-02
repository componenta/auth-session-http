<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfMiddleware;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenManager;
use Componenta\Http\Middleware\Csrf\CsrfMiddleware;
use Componenta\Identity\UuidFactory;
use DateTimeImmutable;
use InvalidArgumentException;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use WeakReference;

final class AuthSessionCsrfConfigurationTest extends TestCase
{
    /** @param array{headerName?: string, fieldName?: string, trustedOrigins?: list<string>, excludedPaths?: list<string>} $settings */
    #[DataProvider('invalidConfigurations')]
    public function testInvalidSettingsAreRejectedDuringConstruction(array $settings, int $keyLength, string $message): void
    {
        $this->expectException(InvalidArgumentException::class);
        $this->expectExceptionMessage($message);

        new AuthSessionCsrfMiddleware(new Psr17Factory(), str_repeat('k', $keyLength), ...$settings);
    }

    /**
     * @return iterable<string, array{
     *     array{headerName?: string, fieldName?: string, trustedOrigins?: list<string>, excludedPaths?: list<string>},
     *     int,
     *     string,
     * }>
     */
    public static function invalidConfigurations(): iterable
    {
        yield 'short key' => [[], 31, 'Auth-session CSRF key must contain between 32 and 4096 bytes.'];
        yield 'long key' => [[], 4097, 'Auth-session CSRF key must contain between 32 and 4096 bytes.'];
        yield 'invalid header name' => [['headerName' => 'CSRF Token'], 32, 'CSRF token header name must be a valid HTTP field name.'];
        yield 'empty form field' => [['fieldName' => ''], 32, 'CSRF form field name is invalid.'];
        yield 'unsupported origin scheme' => [
            ['trustedOrigins' => ['ftp://console.example.test']],
            32,
            'must be an explicit HTTP(S) origin.',
        ];
        yield 'relative excluded path' => [
            ['excludedPaths' => ['health']],
            32,
            'Excluded CSRF paths must be unambiguous non-root absolute path prefixes',
        ];
    }

    public function testProcessesTwoSessionsIndependentlyAndDoesNotRetainEither(): void
    {
        $key = str_repeat('k', 32);
        $middleware = new AuthSessionCsrfMiddleware(responses: new Psr17Factory(), key: $key);
        self::assertSame(['key' => '[REDACTED]'], $middleware->__debugInfo());

        foreach ([200, 202] as $status) {
            $session = self::session();
            $reference = WeakReference::create($session);
            $expected = (new AuthSessionCsrfTokenManager($session, $key))->getActive();
            $response = new Response($status);
            $handler = new class($response, $expected) implements RequestHandlerInterface {
                public function __construct(private ResponseInterface $response, private string $expected) {}

                public function handle(ServerRequestInterface $request): ResponseInterface
                {
                    $manager = $request->getAttribute(CsrfMiddleware::ATTR_TOKEN_MANAGER);
                    TestCase::assertInstanceOf(AuthSessionCsrfTokenManager::class, $manager);
                    TestCase::assertTrue(hash_equals($this->expected, $manager->getActive()));

                    return $this->response;
                }
            };
            $request = (new ServerRequest('GET', 'https://example.test/account'))
                ->withAttribute(AuthSession::class, $session);

            self::assertSame($response, $middleware->process($request, $handler));
            unset($request, $session, $handler);
            self::assertNull($reference->get());
        }
    }

    public function testExclusionUsesTheOriginalConfigurationReference(): void
    {
        $path = '/health';
        $middleware = new AuthSessionCsrfMiddleware(
            responses: new Psr17Factory(),
            key: str_repeat('k', 32),
            excludedPaths: [&$path],
        );
        $path = '/ready';
        $request = (new ServerRequest('GET', 'https://example.test/health'))
            ->withAttribute(AuthSession::class, self::session());
        $response = new Response(204);
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::once())->method('handle')->with(self::identicalTo($request))->willReturn($response);

        self::assertSame($response, $middleware->process($request, $handler));
    }

    public function testRequiresATypedSessionEvenOnAnExcludedPath(): void
    {
        $middleware = new AuthSessionCsrfMiddleware(
            new Psr17Factory(),
            str_repeat('k', 32),
            excludedPaths: ['/health'],
        );
        $handler = $this->createMock(RequestHandlerInterface::class);
        $handler->expects(self::never())->method('handle');

        $response = $middleware->process(new ServerRequest('GET', 'https://example.test/health'), $handler);

        self::assertSame(403, $response->getStatusCode());
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
        self::assertSame('no-cache', $response->getHeaderLine('Pragma'));
    }

    public function testTrustedOriginsDoNotFollowCallerReferences(): void
    {
        $origin = 'https://console.example.test';
        $key = str_repeat('k', 32);
        $middleware = new AuthSessionCsrfMiddleware(
            new Psr17Factory(),
            $key,
            trustedOrigins: [&$origin],
        );
        $origin = 'https://other.example.test';
        $session = self::session();
        $request = (new ServerRequest('POST', 'https://example.test/account'))
            ->withAttribute(AuthSession::class, $session)
            ->withHeader('Origin', 'https://console.example.test')
            ->withHeader('X-CSRF-Token', (new AuthSessionCsrfTokenManager($session, $key))->generate());
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn(new Response(204));

        self::assertSame(403, $middleware->process(
            $request->withHeader('Origin', $origin),
            $handler,
        )->getStatusCode());
        self::assertSame(204, $middleware->process($request, $handler)->getStatusCode());
    }

    public function testExcludedPathsDoNotFollowCallerReferences(): void
    {
        $path = '/health';
        $middleware = new AuthSessionCsrfMiddleware(
            new Psr17Factory(),
            str_repeat('k', 32),
            excludedPaths: [&$path],
        );
        $path = '/account';
        $session = self::session();
        $handler = $this->createStub(RequestHandlerInterface::class);
        $handler->method('handle')->willReturn(new Response(204));

        self::assertSame(403, $middleware->process(
            (new ServerRequest('POST', 'https://example.test/account'))->withAttribute(AuthSession::class, $session),
            $handler,
        )->getStatusCode());
        self::assertSame(204, $middleware->process(
            (new ServerRequest('POST', 'https://example.test/health'))->withAttribute(AuthSession::class, $session),
            $handler,
        )->getStatusCode());
    }

    private static function session(): AuthSession
    {
        $now = new DateTimeImmutable('2030-01-01T00:00:00+00:00');
        $uuids = new UuidFactory();

        return new AuthSession(
            $uuids->generate(),
            $uuids->generate(),
            new AuthenticationEvidence(['password']),
            1,
            $now,
            null,
            $now,
            $now->modify('+1 hour'),
            $now->modify('+8 hours'),
        );
    }
}
