<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialCookie;
use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class PreAuthenticationCookieTransport
{
    public string $sameSite;

    private CredentialCookie $cookie;

    public function __construct(
        public string $name = '__Host-auth_pre',
        string $sameSite = 'Lax',
        CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        $this->cookie = new CredentialCookie($this->name, $sameSite, $limits);
        $this->sameSite = $this->cookie->sameSite->value;
    }

    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?PreAuthenticationCredential {
        $value = $this->cookie->extract($request);
        if ($value === null) {
            return null;
        }

        try {
            return PreAuthenticationCredential::fromString($value);
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }
    }

    public function store(
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        PreAuthenticationCredential $credential,
    ): ResponseInterface {
        return $this->cookie->store($response, $credential->toString());
    }

    public function remove(#[\SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        return $this->cookie->remove($response);
    }

}
