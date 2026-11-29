<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Session\PreAuthenticationCredential;
use Componenta\Http\Cookie\Cookie;
use Componenta\Http\Cookie\CookieDefinition;
use Componenta\Http\Cookie\SameSite;
use Componenta\Http\Cookie\SetCookieHeaders;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class PreAuthenticationCookieTransport
{
    public string $sameSite;

    private CookieDefinition $definition;

    public function __construct(
        public string $name = '__Host-auth_pre',
        string $sameSite = 'Lax',
    ) {
        if (!str_starts_with($this->name, '__Host-')) {
            throw new \InvalidArgumentException('Pre-authentication cookie must use a __Host- name.');
        }

        $policy = SameSite::fromString($sameSite);
        $this->definition = new CookieDefinition($this->name, sameSite: $policy);
        $this->sameSite = $policy->value;
    }

    public function extract(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?PreAuthenticationCredential {
        $cookies = $request->getCookieParams();

        if (!array_key_exists($this->name, $cookies)) {
            return null;
        }

        $value = $cookies[$this->name];

        if (!is_string($value) || $value === '') {
            throw InvalidPayloadException::invalidField($this->name);
        }

        try {
            return PreAuthenticationCredential::fromString($value);
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }
    }

    public function store(
        ResponseInterface $response,
        #[\SensitiveParameter]
        PreAuthenticationCredential $credential,
    ): ResponseInterface {
        return $this->replaceCookie(
            $response,
            $this->definition->create($credential->toString()),
        );
    }

    public function remove(ResponseInterface $response): ResponseInterface
    {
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
        return $response->withHeader(
            'Set-Cookie',
            SetCookieHeaders::replace($response->getHeader('Set-Cookie'), $cookie),
        );
    }
}
