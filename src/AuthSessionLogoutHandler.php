<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Session\AuthSession;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\RevocationReason;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

final readonly class AuthSessionLogoutHandler implements RequestHandlerInterface
{
    public LogoutRequestGuard $requestGuard;

    public function __construct(
        private SessionCookieTransport $transport,
        private AuthSessionManagerInterface $sessions,
        private ResponseFactoryInterface $responses,
        ?LogoutRequestGuard $requestGuard = null,
    ) {
        $this->requestGuard = $requestGuard ?? new LogoutRequestGuard($responses);
    }

    #[\Override]
    public function handle(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
    ): ResponseInterface {
        $refusal = $this->requestGuard->check($request);
        if ($refusal !== null) {
            return $refusal;
        }

        // Independent revocation paths must all be attempted, even if
        // clearing deferred credentials or reading a presented cookie fails.
        // Report the first failure rather than acknowledging a partial logout.
        $failure = null;
        try {
            $state = $request->getAttribute(CredentialTransportState::class);
            if ($state instanceof CredentialTransportState) {
                $state->clear($this->transport);
            }
        } catch (\Throwable $exception) {
            $failure = $exception;
        }

        try {
            $session = $request->getAttribute(AuthSession::class);
            if ($session instanceof AuthSession) {
                $this->sessions->revoke($session->uuid, RevocationReason::Logout);
            }
        } catch (\Throwable $exception) {
            $failure ??= $exception;
        }

        try {
            $payload = $this->transport->extract($request);
            if ($payload instanceof SessionCredentialPayload) {
                $this->sessions->revokePresentedCredential(
                    $payload->credential,
                    RevocationReason::Logout,
                );
            }
        } catch (\Throwable $exception) {
            $failure ??= $exception;
        }

        if ($failure !== null) {
            throw $failure;
        }

        return CredentialResponseHeaders::apply(
            $this->transport->remove(
                $request,
                $this->responses->createResponse(204),
            ),
        );
    }
}
