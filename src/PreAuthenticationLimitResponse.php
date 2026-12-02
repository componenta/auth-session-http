<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;

final class PreAuthenticationLimitResponse
{
    private function __construct() {}

    public static function create(
        ResponseFactoryInterface $responses,
        PreAuthenticationLimitExceeded $limit,
    ): ResponseInterface {
        return CredentialResponseHeaders::apply(
            $responses->createResponse($limit->capacityExceeded ? 503 : 429)
                ->withHeader('Retry-After', (string) $limit->retryAfter),
        );
    }
}
