<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Componenta\Auth\AuthenticationResult;
use Componenta\Auth\AuthenticationStrategyInterface;
use Componenta\Auth\ContextInterface;
use Componenta\Auth\Denied\InvalidCredentials;
use Componenta\Auth\Session\AuthSessionManagerInterface;
use Componenta\Identity\IdentityProviderInterface;

final readonly class SessionAuthenticationStrategy implements AuthenticationStrategyInterface
{
    public function __construct(
        private AuthSessionManagerInterface $sessions,
        private IdentityProviderInterface $identities,
    ) {}

    #[\Override]
    public function supports(
        #[\SensitiveParameter]
        object $payload,
        #[\SensitiveParameter]
        ContextInterface $context,
    ): bool {
        return $payload instanceof SessionCredentialPayload;
    }

    #[\Override]
    public function attempt(
        #[\SensitiveParameter]
        object $payload,
        #[\SensitiveParameter]
        ContextInterface $context,
    ): AuthenticationResult {
        if (!$payload instanceof SessionCredentialPayload) {
            return $this->denied();
        }

        $session = $this->sessions->resume($payload->credential);

        if ($session === null) {
            return $this->denied();
        }

        $identity = $this->identities->findByUuid($session->subjectId);

        if (
            $identity === null
            || !$identity->uuid->equals($session->subjectId)
        ) {
            return $this->denied();
        }

        // Resolving the identity may wait on another service. Admit only the
        // same session generation if the presented credential is still live.
        $current = $this->sessions->resume($payload->credential);
        if (
            $current === null
            || !$current->uuid->equals($session->uuid)
            || !$current->subjectId->equals($session->subjectId)
            || $current->credentialGeneration !== $session->credentialGeneration
        ) {
            return $this->denied();
        }

        return new AuthenticationResult(
            subject: $identity,
            state: $current,
            evidence: $current->evidence,
        );
    }

    private function denied(): AuthenticationResult
    {
        return new AuthenticationResult(
            new InvalidCredentials(),
            continueOnFailure: true,
        );
    }
}
