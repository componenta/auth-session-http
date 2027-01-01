<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Csrf;

use Componenta\Auth\Denied\Unauthorized;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Http\JsonResponseBody;
use Componenta\Auth\Session\AuthSession;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

/** Mount on a protected GET route after session authentication. */
final readonly class AuthSessionCsrfTokenHandler implements RequestHandlerInterface
{
    public function __construct(
        private ResponseFactoryInterface $responses,
        #[\SensitiveParameter]
        private string $key,
        private DeniedResponseFactoryInterface $deniedResponses,
    ) {
        AuthSessionCsrfTokenManager::assertValidKey($key);
    }

    /** @return array{key: string} */
    public function __debugInfo(): array
    {
        return ['key' => '[REDACTED]'];
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $reason = $request->getAttribute(DeniedReasonInterface::class);
        if ($reason instanceof DeniedReasonInterface) {
            return $this->deniedResponses->create($reason);
        }

        $session = $request->getAttribute(AuthSession::class);
        $identity = $request->getAttribute(IdentityInterface::class);
        if (
            !$session instanceof AuthSession
            || !$identity instanceof IdentityInterface
            || !$session->subjectId->equals($identity->uuid)
        ) {
            return $this->deniedResponses->create(new Unauthorized());
        }

        $token = (new AuthSessionCsrfTokenManager($session, $this->key))->generate();

        return JsonResponseBody::create($this->responses, 200, ['token' => $token]);
    }
}
