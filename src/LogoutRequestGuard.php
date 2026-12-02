<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Http\Origin;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

/**
 * Same-origin CSRF protection for logout, including when a credential has
 * expired or rotated and no active session is available for token validation.
 */
final readonly class LogoutRequestGuard implements MiddlewareInterface
{
    private ?Origin $targetOrigin;

    public function __construct(
        private ResponseFactoryInterface $responses,
        ?string $targetOrigin = null,
    ) {
        $origin = $targetOrigin === null ? null : Origin::fromSerialized($targetOrigin);
        if ($targetOrigin !== null && ($origin === null || $origin->opaque)) {
            throw new \InvalidArgumentException('Logout target origin must be an HTTP(S) origin.');
        }
        $this->targetOrigin = $origin;
    }

    #[\Override]
    public function process(
        #[\SensitiveParameter] ServerRequestInterface $request,
        RequestHandlerInterface $handler,
    ): ResponseInterface {
        return $this->check($request) ?? $handler->handle($request);
    }

    /** Returns a refusal, or null for a same-origin POST. */
    public function check(#[\SensitiveParameter] ServerRequestInterface $request): ?ResponseInterface
    {
        if ($request->getMethod() !== 'POST') {
            return CredentialResponseHeaders::apply(
                $this->responses->createResponse(405)->withHeader('Allow', 'POST'),
            );
        }

        $uri = $request->getUri();
        $target = $this->targetOrigin ?? Origin::fromComponents(
            $uri->getScheme(),
            $uri->getHost(),
            $uri->getPort(),
        );
        $hasOrigin = $request->hasHeader('Origin');
        $headers = array_values($request->getHeader($hasOrigin ? 'Origin' : 'Referer'));
        $source = count($headers) !== 1 ? null : (
            $hasOrigin ? Origin::fromSerialized($headers[0]) : Origin::fromUri($headers[0])
        );

        if ($target === null || $source === null || $source->opaque || !$source->equals($target)) {
            return CredentialResponseHeaders::apply($this->responses->createResponse(403));
        }

        return null;
    }
}
