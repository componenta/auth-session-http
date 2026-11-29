<?php

declare(strict_types=1);

namespace Componenta\Auth\Session\Http\Internal;

use Componenta\Auth\Http\Exception\InvalidPayloadException;
use Componenta\Auth\Http\Exception\TransportException;
use Componenta\Auth\Session\PreAuthenticationRequestToken;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use SensitiveParameter;
use Throwable;

/** @internal Shared request-token header policy for both browser boundaries. */
final readonly class PreAuthenticationTokenHeader
{
    private const array RESERVED = [
        'age', 'allow', 'authorization', 'cache-control', 'connection',
        'cookie', 'date', 'etag', 'expect', 'expires', 'host', 'keep-alive',
        'last-modified', 'location', 'origin', 'pragma', 'range', 'referer',
        'retry-after', 'set-cookie', 'te', 'trailer', 'transfer-encoding',
        'upgrade', 'vary', 'www-authenticate',
    ];

    public function __construct(private string $name)
    {
        $lower = strtolower($name);
        if (preg_match('/\A[!#$%&\'*+.^_\x60|~0-9A-Za-z-]+\z/D', $name) !== 1
            || in_array($lower, self::RESERVED, true)
            || str_starts_with($lower, 'content-')
            || str_starts_with($lower, 'access-control-')
            || str_starts_with($lower, 'proxy-')
            || str_starts_with($lower, 'sec-')) {
            throw new \InvalidArgumentException('Pre-authentication request-token header name is invalid.');
        }
    }

    public function extract(#[SensitiveParameter] ServerRequestInterface $request): PreAuthenticationRequestToken
    {
        try {
            $value = $request->getHeaderLine($this->name);
        } catch (Throwable) {
            throw new TransportException('Could not read pre-authentication request token.');
        }

        if ($value === '') {
            throw InvalidPayloadException::missingField($this->name);
        }

        try {
            return PreAuthenticationRequestToken::fromString($value);
        } catch (\InvalidArgumentException) {
            throw InvalidPayloadException::invalidField($this->name);
        }
    }

    public function store(
        #[SensitiveParameter] ResponseInterface $response,
        #[SensitiveParameter] PreAuthenticationRequestToken $token,
    ): ResponseInterface {
        try {
            return $response->withHeader($this->name, $token->toString());
        } catch (Throwable) {
            throw new TransportException('Could not publish pre-authentication request token.');
        }
    }

    public function remove(#[SensitiveParameter] ResponseInterface $response): ResponseInterface
    {
        try {
            return $response->withoutHeader($this->name);
        } catch (Throwable) {
            throw new TransportException('Could not remove pre-authentication request token.');
        }
    }
}
