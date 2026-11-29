<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\Http\CredentialResponseHeaders;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Http\PayloadStorageInterface;
use Componenta\Auth\Session\AuthSessionGrant;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Auth\Session\RevocationReason;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;

final readonly class AuthSessionGrantPublisher
{
    public function __construct(
        private AuthSessionManagerInterface $sessions,
        private PayloadStorageInterface $storage,
    ) {}

    /** An existing transport state owns deferred publication and compensation. */
    public function publish(
        #[\SensitiveParameter]
        ServerRequestInterface $request,
        #[\SensitiveParameter]
        ResponseInterface $response,
        #[\SensitiveParameter]
        AuthSessionGrant $grant,
    ): ResponseInterface {
        try {
            $current = $this->sessions->isGrantCurrent($grant);
        } catch (\Throwable $exception) {
            $this->sessions->revokeGrant($grant, RevocationReason::SecurityEvent);

            throw $exception;
        }

        if (!$current) {
            throw new \RuntimeException(
                'Authentication-session grant is no longer current.',
            );
        }

        $validate = function () use ($grant): void {
            if (!$this->sessions->isGrantCurrent($grant)) {
                throw new \RuntimeException('Authentication-session grant is no longer current.');
            }
        };

        try {
            $state = $request->getAttribute(CredentialTransportState::class);

            if (!$state instanceof CredentialTransportState) {
                $published = CredentialResponseHeaders::apply(
                    $this->storage->store(
                        $request,
                        $response,
                        new SessionCredentialPayload($grant->credential),
                    ),
                );
                $validate();

                return $published;
            }

            $scope = AuthSessionGrant::class . ':' . $grant->session->uuid->toString();
        } catch (\Throwable $exception) {
            $this->sessions->revokeGrant(
                $grant,
                RevocationReason::SecurityEvent,
            );

            throw $exception;
        }

        // Registration transfers ownership, including synchronous discard when
        // the state is already cleared. Do not compensate a failing callback twice.
        $state->onDiscard(function () use ($grant): void {
            $this->sessions->revokeGrant(
                $grant,
                RevocationReason::SecurityEvent,
            );
        });
        $state->queue(
            $this->storage,
            new SessionCredentialPayload($grant->credential),
            validation: $validate,
            validationScope: $scope,
        );

        return $response;
    }
}
