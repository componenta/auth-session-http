<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Http\TransportInterface;
use Componenta\Auth\Session\SessionCredential;
use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\CookieHeaderLimits;
use Componenta\Http\Cookie\SameSite;
use Componenta\Http\Cookie\Psr7\ServerRequestCookies;
use Componenta\Http\Cookie\Psr7\ResponseCookies;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class SessionCookieTransport implements TransportInterface
{
    public string $sameSite;

    private CookieDefinition $definition;

    public function __construct(
        public string $name = '__Host-auth_session',
        string $sameSite = 'Lax',
        private CookieHeaderLimits $limits = new CookieHeaderLimits(),
    ) {
        if (!str_starts_with($this->name, '__Host-')) {
            throw new \InvalidArgumentException('Authentication-session cookie must use a __Host- name.');
        }

        $policy = SameSite::fromString($sameSite);
        $this->definition = new CookieDefinition($this->name, sameSite: $policy);
        $this->sameSite = $policy->value;
    }

    #[\Override]
    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?object {
        try {
            $value = ServerRequestCookies::get($request, $this->name, $this->limits);
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }

        if ($value === null) {
            return null;
        }

        if ($value === '') {
            throw InvalidPayloadException::invalidField($this->name);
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

        try {
            $cookie = $this->definition->create($payload->credential->toString());
        } catch (\InvalidArgumentException $exception) {
            throw new TransportException('Credential cannot be represented by the configured cookie.', previous: $exception);
        }

        return $this->replaceCookie($response, $cookie);
    }

    #[\Override]
    public function remove(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
    ): ResponseInterface {
        return $this->replaceCookie(
            $response,
            $this->definition->expire(),
        );
    }

    private function replaceCookie(
        ResponseInterface $response,
        #[\SensitiveParameter]
        Cookie $cookie,
    ): ResponseInterface {
        try {
            return ResponseCookies::setExclusive($response, $cookie);
        } catch (\InvalidArgumentException $exception) {
            throw new TransportException('Conflicting or malformed response cookie fields.', previous: $exception);
        }
    }
}
