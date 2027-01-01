<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Denied\Unauthorized;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\DeniedResponseFactory;
use Componenta\Auth\Http\DeniedResponseFactoryInterface;
use Componenta\Auth\Http\JsonResponseBody;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;

/** One public sign-in response for absent and unusable sessions on protected routes. */
final readonly class SessionDeniedResponseFactory implements DeniedResponseFactoryInterface
{
    private DeniedResponseFactoryInterface $fallback;

    public function __construct(
        private ResponseFactoryInterface $responses,
        private AuthenticationChallenge $wwwAuthenticate,
        ?DeniedResponseFactoryInterface $fallback = null,
    ) {
        $this->fallback = $fallback ?? new DeniedResponseFactory(
            $responses,
            ['rate_limited' => 429],
            defaultStatus: 403,
        );
    }

    #[\Override]
    public function create(#[\SensitiveParameter] DeniedReasonInterface $reason): ResponseInterface
    {
        if (!$reason instanceof Unauthorized && !$reason instanceof InvalidCredentials) {
            return $this->fallback->create($reason);
        }

        return $this->wwwAuthenticate->apply(JsonResponseBody::create(
            $this->responses,
            401,
            ['error' => ['code' => 'authentication_required']],
        ));
    }
}
