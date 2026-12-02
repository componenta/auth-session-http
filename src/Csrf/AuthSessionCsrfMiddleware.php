<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Csrf;

use Componenta\Auth\Session\AuthSession;
use Componenta\Http\Middleware\Csrf\CsrfMiddleware;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class AuthSessionCsrfMiddleware implements MiddlewareInterface
{
    private CsrfMiddleware $csrf;

    /**
     * @param list<string> $trustedOrigins
     * @param list<string> $excludedPaths
     */
    public function __construct(
        private ResponseFactoryInterface $responses,
        #[\SensitiveParameter]
        string $key,
        string $headerName = 'X-CSRF-Token',
        string $fieldName = '_csrf_token',
        bool $checkOrigin = true,
        array $trustedOrigins = [],
        array $excludedPaths = [],
    ) {
        $length = strlen($key);
        if ($length < 32 || $length > 4096) {
            throw new \InvalidArgumentException('Auth-session CSRF key must contain between 32 and 4096 bytes.');
        }

        $this->csrf = new CsrfMiddleware(
            tokenManager: static function (ServerRequestInterface $request) use ($key): AuthSessionCsrfTokenManager {
                $session = $request->getAttribute(AuthSession::class);
                if (!$session instanceof AuthSession) {
                    throw new \LogicException('Auth-session CSRF requires a typed session.');
                }

                return new AuthSessionCsrfTokenManager($session, $key);
            },
            responseFactory: $responses,
            headerName: $headerName,
            fieldName: $fieldName,
            checkOrigin: $checkOrigin,
            trustedOrigins: $trustedOrigins,
            excludedPaths: $excludedPaths,
        );
    }

    /** @return array{key: string} */
    public function __debugInfo(): array
    {
        return ['key' => '[REDACTED]'];
    }

    #[\Override]
    public function process(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        $session = $request->getAttribute(AuthSession::class);

        if (!$session instanceof AuthSession) {
            return $this->responses->createResponse(403)
                ->withHeader('Cache-Control', 'no-store')
                ->withHeader('Pragma', 'no-cache');
        }

        return $this->csrf->process($request, $handler);
    }
}
