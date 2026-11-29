<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Session\PreAuthenticationGrant;
use Componenta\Auth\Session\Http\Internal\PreAuthenticationTokenHeader;
use Psr\Http\Message\ResponseInterface;

final readonly class PreAuthenticationGrantPublisher
{
    private PreAuthenticationTokenHeader $header;

    public function __construct(
        private PreAuthenticationCookieTransport $cookies,
        string $requestTokenHeader = 'X-Pre-Auth-Token',
    ) {
        $this->header = new PreAuthenticationTokenHeader($requestTokenHeader);
    }

    public function publish(
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        PreAuthenticationGrant $grant,
    ): ResponseInterface {
        $response = $this->cookies->store($response, $grant->credential);
        return CredentialResponseHeaders::apply($this->header->store($response, $grant->requestToken));
    }

    public function clear(#[\SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        $response = $this->cookies->remove($response);
        return CredentialResponseHeaders::apply($this->header->remove($response));
    }
}
