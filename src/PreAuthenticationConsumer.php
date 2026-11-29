<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Componenta\Auth\Session\PreAuthenticationTransaction;
use Componenta\Auth\Session\Http\Internal\PreAuthenticationTokenHeader;
use Psr\Http\Message\ServerRequestInterface;

final readonly class PreAuthenticationConsumer
{
    private PreAuthenticationTokenHeader $header;

    public function __construct(
        private PreAuthenticationManagerInterface $transactions,
        private PreAuthenticationCookieTransport $cookies,
        string $requestTokenHeader = 'X-Pre-Auth-Token',
    ) {
        $this->header = new PreAuthenticationTokenHeader($requestTokenHeader);
    }

    public function verify(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?PreAuthenticationTransaction {
        [$credential, $requestToken] = $this->credentials($request);

        if ($credential === null || $requestToken === null) {
            return null;
        }

        return $this->transactions->verify($credential, $requestToken);
    }

    public function consume(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ?PreAuthenticationTransaction {
        [$credential, $requestToken] = $this->credentials($request);

        if ($credential === null || $requestToken === null) {
            return null;
        }

        return $this->transactions->consume($credential, $requestToken);
    }

    /**
     * @return array{
     *     \Componenta\Auth\Session\PreAuthenticationCredential|null,
     *     PreAuthenticationRequestToken|null
     * }
     */
    private function credentials(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): array {
        $credential = $this->cookies->extract($request);

        if ($credential === null) {
            return [null, null];
        }

        return [$credential, $this->header->extract($request)];
    }
}
