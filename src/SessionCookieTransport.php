<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialCookie;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\TransportInterface;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class SessionCookieTransport implements TransportInterface
{
    public string $sameSite;

    private CredentialCookie $cookie;

    public function __construct(
        public string $name = '__Host-auth_session',
        string $sameSite = 'Lax',
        CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        $this->cookie = new CredentialCookie($this->name, $sameSite, $limits);
        $this->sameSite = $this->cookie->sameSite->value;
    }

    #[\Override]
    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?object {
        $value = $this->cookie->extract($request);
        if ($value === null) {
            return null;
        }

        try {
            $credential = SessionCredential::fromString($value);
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }

        return new SessionCredentialPayload($credential);
    }

    #[\Override]
    public function store(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        object $payload,
    ): ResponseInterface {
        if (!$payload instanceof SessionCredentialPayload) {
            throw new TransportException(
                'Authentication-session cookie transport received an unsupported payload.',
            );
        }

        return $this->cookie->store($response, $payload->credential->toString());
    }

    #[\Override]
    public function remove(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return $this->cookie->remove($response);
    }

}
