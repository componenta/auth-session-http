<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http;

use Closure;
use Componenta\Auth\AuthenticationEvidence;
use Componenta\Auth\DeniedReasonInterface;
use Componenta\Auth\Http\CredentialTransportState;
use Componenta\Auth\Session\AuthenticatedSessionIssuer;
use Componenta\Identity\IdentityInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;

/** Issue and publish the browser session after the factor and pre-auth transaction are consumed. */
final readonly class BrowserLoginCompletion
{
    public function __construct(
        private AuthenticatedSessionIssuer $sessions,
        private SessionMetadataExtractorInterface $metadata,
        private AuthSessionGrantPublisher $publisher,
        private PreAuthenticationGrantPublisher $preAuthentication,
    ) {}

    /**
     * The caller prepares the success response, including clearing the pre-auth cookie.
     * An admission denial clears that cookie on the caller's denial response.
     *
     * @param Closure(DeniedReasonInterface): ResponseInterface $denied
     */
    public function complete(
        #[SensitiveParameter] ServerRequestInterface $request,
        #[SensitiveParameter] ResponseInterface $response,
        #[SensitiveParameter] IdentityInterface $identity,
        #[SensitiveParameter] AuthenticationEvidence $evidence,
        Closure $denied,
    ): ResponseInterface {
        $transportState = $request->getAttribute(CredentialTransportState::class);
        if ($transportState instanceof CredentialTransportState) {
            $transportState->discardQueued(terminal: true);
        }

        $grant = $this->sessions->issue($identity, $evidence, $this->metadata->extract($request));
        if ($grant instanceof DeniedReasonInterface) {
            return $this->preAuthentication->clear($denied($grant));
        }

        return $this->publisher->publish($request, $response, $grant);
    }
}
