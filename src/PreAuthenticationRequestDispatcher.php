<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Closure;
use Componenta\Auth\Session\Exception\PreAuthenticationLimitExceeded;
use Componenta\Auth\Session\PreAuthenticationManagerInterface;
use Componenta\Identity\UuidInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use SensitiveParameter;
use Throwable;

/** Issue a browser-bound grant and enqueue the request associated with it. */
final readonly class PreAuthenticationRequestDispatcher
{
    public function __construct(
        private PreAuthenticationManagerInterface $transactions,
        private PreAuthenticationGrantPublisher $publisher,
        private ResponseFactoryInterface $responses,
    ) {}

    /**
     * On an issuance limit, return the limit response without enqueuing work.
     * If publishing or enqueuing throws, attempt to consume the grant before
     * rethrowing. A failure during consumption propagates to the caller.
     *
     * @param Closure(UuidInterface): void $enqueue
     */
    public function dispatch(
        #[SensitiveParameter]
        ResponseInterface $response,
        int $ttlSeconds,
        #[SensitiveParameter]
        Closure $enqueue,
    ): ResponseInterface {
        try {
            $grant = $this->transactions->create($ttlSeconds);
        } catch (PreAuthenticationLimitExceeded $exception) {
            return PreAuthenticationLimitResponse::create($this->responses, $exception);
        }

        try {
            $response = $this->publisher->publish($response, $grant);
            $enqueue($grant->transaction->uuid);
        } catch (Throwable $exception) {
            $this->transactions->consume($grant->credential, $grant->requestToken);

            throw $exception;
        }

        return $response;
    }
}
