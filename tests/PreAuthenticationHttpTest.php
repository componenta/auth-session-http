<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\Session\Http\PreAuthenticationConsumer;
use Componenta\Auth\Session\Http\PreAuthenticationCookieTransport;
use Componenta\Auth\Session\Http\PreAuthenticationGrantPublisher;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Auth\Session\PreAuthenticationGrant;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Identity\Uuid;
use DateTimeImmutable;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\DataProvider;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final class PreAuthenticationHttpTest extends TestCase
{
    public function testPublisherSeparatesHttpOnlyCookieFromRequestToken(): void
    {
        $grant = self::grant();
        $response = (new PreAuthenticationGrantPublisher(
            new PreAuthenticationCookieTransport(),
        ))->publish(new Response(), $grant);

        $cookie = $response->getHeaderLine('Set-Cookie');

        self::assertStringContainsString('__Host-auth_pre=', $cookie);
        self::assertStringContainsString('HttpOnly', $cookie);
        self::assertStringContainsString('Secure', $cookie);
        self::assertStringNotContainsString(
            $grant->requestToken->toString(),
            $cookie,
        );
        self::assertSame(
            $grant->requestToken->toString(),
            $response->getHeaderLine('X-Pre-Auth-Token'),
        );
        self::assertSame('no-store', $response->getHeaderLine('Cache-Control'));
    }

    public function testConsumerSeparatesVerifyAndConsume(): void
    {
        $grant = self::grant();
        $manager = new PreAuthenticationManagerFixture($grant->transaction);
        $consumer = new PreAuthenticationConsumer(
            $manager,
            new PreAuthenticationCookieTransport(),
        );
        $request = (new ServerRequest('POST', '/verify'))
            ->withCookieParams([
                '__Host-auth_pre' => $grant->credential->toString(),
            ])
            ->withHeader(
                'X-Pre-Auth-Token',
                $grant->requestToken->toString(),
            );

        self::assertSame($grant->transaction, $consumer->verify($request));
        self::assertSame(1, $manager->verifications);
        self::assertSame(0, $manager->consumptions);

        self::assertSame($grant->transaction, $consumer->consume($request));
        self::assertSame(1, $manager->consumptions);
    }

    /** @return iterable<string, array{string}> */
    public static function invalidHeaderNames(): iterable
    {
        foreach (['Set-Cookie', 'sEt-CoOkIe', 'Cookie', 'Cache-Control', 'Pragma',
            'Content-Type', 'Content-Length', 'Transfer-Encoding', 'Authorization',
            'Proxy-Authorization', 'Access-Control-Allow-Origin', 'Sec-Fetch-Site',
            'Connection', 'Host', 'Origin', '', "bad\r\nname", 'with space'] as $index => $name) {
            yield 'invalid field ' . $index => [$name];
        }
    }

    #[DataProvider('invalidHeaderNames')]
    public function testPublisherRejectsNamesThatConflictWithProtocolHeaders(string $name): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new PreAuthenticationGrantPublisher(new PreAuthenticationCookieTransport(), $name);
    }

    #[DataProvider('invalidHeaderNames')]
    public function testConsumerRejectsNamesThatConflictWithProtocolHeaders(string $name): void
    {
        $manager = $this->createStub(PreAuthenticationManagerInterface::class);
        $this->expectException(\InvalidArgumentException::class);
        new PreAuthenticationConsumer($manager, new PreAuthenticationCookieTransport(), $name);
    }

    public function testCustomTokenHeaderRoundTripAndClearPreserveOtherCookies(): void
    {
        $grant = self::grant();
        $cookie = new PreAuthenticationCookieTransport();
        $header = 'Application-Preauth';
        $publisher = new PreAuthenticationGrantPublisher($cookie, $header);
        $other = 'other=x; Path=/; Secure; HttpOnly';
        $original = new Response(204, ['Set-Cookie' => [$other], 'X-Other' => 'keep']);

        $response = $publisher->publish($original, $grant);

        self::assertSame($grant->requestToken->toString(), $response->getHeaderLine($header));
        self::assertSame([$other, '__Host-auth_pre=' . $grant->credential->toString()
            . '; Path=/; SameSite=Lax; Secure; HttpOnly'], $response->getHeader('Set-Cookie'));
        $request = (new ServerRequest('POST', '/verify'))
            ->withHeader('Cookie', '__Host-auth_pre=' . $grant->credential->toString())
            ->withHeader(strtolower($header), $response->getHeaderLine($header));
        $manager = $this->createMock(PreAuthenticationManagerInterface::class);
        $manager->expects(self::once())->method('verify')->with(
            self::callback(static fn(PreAuthenticationCredential $value): bool => $value->toString() === $grant->credential->toString()),
            self::callback(static fn(PreAuthenticationRequestToken $value): bool => $value->toString() === $grant->requestToken->toString()),
        )->willReturn($grant->transaction);
        self::assertSame($grant->transaction, (new PreAuthenticationConsumer($manager, $cookie, $header))->verify($request));

        $cleared = $publisher->clear($response);

        self::assertFalse($cleared->hasHeader($header));
        self::assertSame([$other, '__Host-auth_pre=; Path=/; SameSite=Lax; Secure; HttpOnly; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0'], $cleared->getHeader('Set-Cookie'));
        self::assertSame('keep', $cleared->getHeaderLine('X-Other'));
        self::assertSame('no-store', $cleared->getHeaderLine('Cache-Control'));
        self::assertSame([$other], $original->getHeader('Set-Cookie'));
        self::assertSame($grant->requestToken->toString(), $response->getHeaderLine($header));
    }

    /** @return iterable<string, array{list<string>, string}> */
    public static function invalidTokens(): iterable
    {
        yield 'missing' => [[], 'Missing required field: X-Pre-Auth-Token'];
        yield 'empty' => [[''], 'Missing required field: X-Pre-Auth-Token'];
        yield 'malformed' => [['invalid'], 'Invalid field: X-Pre-Auth-Token'];
        yield 'duplicate' => [[str_repeat('A', 43), str_repeat('A', 43)], 'Invalid field: X-Pre-Auth-Token'];
    }

    /** @param list<string> $fields */
    #[DataProvider('invalidTokens')]
    public function testInvalidTokenDoesNotReachVerificationOrConsumption(array $fields, string $message): void
    {
        $grant = self::grant();
        $request = (new ServerRequest('POST', '/verify'))
            ->withCookieParams(['__Host-auth_pre' => $grant->credential->toString()]);
        if ($fields !== []) {
            $request = $request->withHeader('X-Pre-Auth-Token', $fields);
        }
        $manager = $this->createMock(PreAuthenticationManagerInterface::class);
        $manager->expects(self::never())->method('verify');
        $manager->expects(self::never())->method('consume');
        $consumer = new PreAuthenticationConsumer($manager, new PreAuthenticationCookieTransport());

        foreach ([$consumer->verify(...), $consumer->consume(...)] as $operation) {
            try {
                $operation($request);
                self::fail('Invalid request token must be rejected.');
            } catch (InvalidPayloadException $failure) {
                self::assertSame($message, $failure->getMessage());
                self::assertSame('X-Pre-Auth-Token', $failure->field);
            }
        }
    }

    public function testReadingTokenTransportFailureIsNotAnInvalidCredential(): void
    {
        $grant = self::grant();
        $request = $this->createStub(ServerRequestInterface::class);
        $request->method('getHeader')->willReturn([]);
        $request->method('hasHeader')->willReturn(false);
        $request->method('getCookieParams')->willReturn(['__Host-auth_pre' => $grant->credential->toString()]);
        $request->method('getHeaderLine')->willThrowException(new \RuntimeException('synthetic-secret-marker'));
        $manager = $this->createMock(PreAuthenticationManagerInterface::class);
        $manager->expects(self::never())->method('verify');

        try {
            (new PreAuthenticationConsumer($manager, new PreAuthenticationCookieTransport()))->verify($request);
            self::fail('Header transport failure must propagate.');
        } catch (TransportException $failure) {
            self::assertSame('Could not read pre-authentication request token.', $failure->getMessage());
            self::assertNull($failure->getPrevious());
        }
    }

    /** @return iterable<string, array{bool, string}> */
    public static function tokenPublicationFailures(): iterable
    {
        yield 'publish' => [false, 'Could not publish pre-authentication request token.'];
        yield 'remove' => [true, 'Could not remove pre-authentication request token.'];
    }

    #[DataProvider('tokenPublicationFailures')]
    public function testTokenPublicationFailureDoesNotExposeTransportException(bool $remove, string $message): void
    {
        $grant = self::grant();
        $response = $this->createStub(ResponseInterface::class);
        $response->method('getHeader')->willReturn([]);
        $response->method('withHeader')->willReturnCallback(
            static function (string $name, mixed $value) use ($response): ResponseInterface {
                if ($name === 'X-Pre-Auth-Token') {
                    throw new \RuntimeException('synthetic-secret-marker');
                }
                return $response;
            },
        );
        $response->method('withoutHeader')->willThrowException(new \RuntimeException('synthetic-secret-marker'));
        $publisher = new PreAuthenticationGrantPublisher(new PreAuthenticationCookieTransport());

        try {
            if ($remove) {
                $publisher->clear($response);
            } else {
                $publisher->publish($response, $grant);
            }
            self::fail('Token header publication failure must propagate.');
        } catch (TransportException $failure) {
            self::assertSame($message, $failure->getMessage());
            self::assertNull($failure->getPrevious());
        }
    }

    private static function grant(): PreAuthenticationGrant
    {
        $created = new DateTimeImmutable('2030-01-01T00:00:00+00:00');

        return new PreAuthenticationGrant(
            new PreAuthenticationTransaction(
                Uuid::fromString(
                    '018f6d5d-3f7a-7a9b-8c2f-123456789abc',
                ),
                $created,
                $created->modify('+5 minutes'),
            ),
            PreAuthenticationCredential::fromBytes(str_repeat('a', 32)),
            PreAuthenticationRequestToken::fromBytes(str_repeat('b', 32)),
        );
    }
}

final class PreAuthenticationManagerFixture implements
    PreAuthenticationManagerInterface
{
    public int $verifications = 0;
    public int $consumptions = 0;

    public function __construct(
        private ?PreAuthenticationTransaction $transaction,
    ) {}

    public function create(int $ttlSeconds = 300): PreAuthenticationGrant
    {
        throw new \LogicException('Not used.');
    }

    public function verify(
        PreAuthenticationCredential $credential,
        PreAuthenticationRequestToken $requestToken,
    ): ?PreAuthenticationTransaction {
        ++$this->verifications;

        return $this->transaction;
    }

    public function consume(
        PreAuthenticationCredential $credential,
        PreAuthenticationRequestToken $requestToken,
    ): ?PreAuthenticationTransaction {
        ++$this->consumptions;

        return $this->transaction;
    }
}
