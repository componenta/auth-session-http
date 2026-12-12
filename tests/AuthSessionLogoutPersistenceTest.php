<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Tests;

use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionPolicy;
use Componenta\Auth\Session\Database\CredentialKeyring;
use Componenta\Auth\Session\Database\DatabaseAuthSessionManager;
use Componenta\Auth\Session\Http\AuthSessionLogoutHandler;
use Componenta\Auth\Session\Http\SessionCookieTransport;
use Componenta\Clock\FrozenClock;
use Componenta\Identity\UuidFactory;
use Composer\InstalledVersions;
use Cycle\Database\Config\DatabaseConfig;
use Cycle\Database\Config\SQLiteDriverConfig;
use Cycle\Database\DatabaseManager;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PDO;
use PHPUnit\Framework\TestCase;

final class AuthSessionLogoutPersistenceTest extends TestCase
{
    public function testRejectedOriginLeavesThePresentedSessionUsable(): void
    {
        if (!in_array('sqlite', PDO::getAvailableDrivers(), true)) {
            self::markTestSkipped('This integration test requires SQLite.');
        }

        $database = (new DatabaseManager(new DatabaseConfig([
            'databases' => ['default' => ['connection' => 'sqlite']],
            'connections' => ['sqlite' => new SQLiteDriverConfig()],
        ])))->database('default');
        $package = InstalledVersions::getInstallPath('componenta/auth-session-database');
        self::assertNotNull($package);
        $schema = file_get_contents($package . '/resources/schema/sqlite.sql');
        self::assertIsString($schema);
        foreach (array_filter(array_map('trim', explode(';', $schema))) as $statement) {
            $database->execute($statement);
        }

        $ids = new UuidFactory();
        $sessions = new DatabaseAuthSessionManager(
            $database,
            $ids,
            new FrozenClock('2030-01-01T00:00:00+00:00', 'UTC'),
            new CredentialKeyring('test', ['test' => str_repeat('k', 32)]),
        );
        $grant = $sessions->create($ids->generate(), new AuthenticationEvidence(['password']), new AuthSessionPolicy(60, 300));
        $active = $sessions->resume($grant->credential);
        self::assertNotNull($active);

        $transport = new SessionCookieTransport();
        $request = (new ServerRequest('POST', 'https://example.test/logout'))
            ->withHeader('Origin', 'https://other.example.test')
            ->withHeader('Referer', 'https://example.test/account')
            ->withAttribute(AuthSession::class, $active)
            ->withCookieParams([$transport->name => $grant->credential->toString()]);
        $response = (new AuthSessionLogoutHandler($transport, $sessions, new Psr17Factory()))->handle($request);

        self::assertSame(403, $response->getStatusCode());
        self::assertFalse($response->hasHeader('Set-Cookie'));
        self::assertEquals($active, $sessions->resume($grant->credential));
    }
}
