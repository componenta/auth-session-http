<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Closure;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Auth\Session\AuthSession;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

/** Renew the request's authentication session with a fresh factor proof. */
final readonly class SessionReauthentication
{
    public function __construct(
        private AuthenticatedSessionIssuer $sessions,
        private AuthSessionGrantPublisher $publisher,
        private ResponseFactoryInterface $responses,
    ) {}

    /**
     * Prepare the factor without consuming it. Return null from either phase
     * to deny reauthentication. The proof is consumed only after creating the
     * success response, and issuance and publication happen only with a proof.
     *
     * @param Closure(array<array-key, mixed>, IdentityInterface, AuthSession, ServerRequestInterface): ((Closure(): (AuthenticationEvidence|null))|null) $prepare
     */
    public function handle(
        #[SensitiveParameter]
        ServerRequestInterface $request,
        #[SensitiveParameter]
        Closure $prepare,
    ): ResponseInterface {
        $identity = $request->getAttribute(IdentityInterface::class);
        $session = $request->getAttribute(AuthSession::class);
        $body = $request->getParsedBody();

        if (
            !$identity instanceof IdentityInterface
            || !$session instanceof AuthSession
            || !$identity->uuid->equals($session->subjectId)
            || !is_array($body)
        ) {
            return $this->denied();
        }

        $consume = $prepare($body, $identity, $session, $request);
        if ($consume === null) {
            return $this->denied();
        }

        $response = $this->responses->createResponse(204);
        $proof = $consume();
        if ($proof === null) {
            return $this->denied();
        }

        $grant = $this->sessions->reauthenticate($session, $identity, $proof);
        if ($grant instanceof DeniedReasonInterface) {
            return $this->denied();
        }

        return $this->publisher->publish($request, $response, $grant);
    }

    private function denied(): ResponseInterface
    {
        return $this->responses->createResponse(401)
            ->withHeader('Cache-Control', 'no-store')
            ->withHeader('Pragma', 'no-cache');
    }
}
