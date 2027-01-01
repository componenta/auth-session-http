# Componenta Auth Session HTTP

Secure browser transport and PSR-15 integration for `componenta/auth-session`.

This package uses `componenta/auth ^5.0`, `componenta/auth-http ^2.3` and
`componenta/auth-session ^2.1`.

Active authentication sessions use a non-persistent `__Host-` cookie with
`Secure`, `HttpOnly`, `Path=/` and explicit `SameSite`. Persistent
remember-me credentials belong to the `componenta/auth-remember-me`
capability package.

This package also owns browser-only session security:

- pre-authentication cookie + request-token binding;
- session assurance middleware;
- activity tracking;
- authentication-session logout/publication;
- CSRF tokens bound to `AuthSession::$uuid + credentialGeneration`.

CSRF lives under `Componenta\Auth\Session\Http\Csrf`. The token manager,
token handler, middleware and factor management guard all require a server key of 32 to
4096 bytes and validate it during construction.

The package requires `componenta/http-csrf-middleware ^4.0.2`. For unsafe browser
requests, Fetch Metadata is used as
defense in depth, Origin/Referer is verified, and the token is bound to the
authoritative authentication session. Middleware integration relies on the
guarded handler being invoked, not on PSR-7 response object identity, so
response decoration such as `Vary` does not turn an accepted request into a
false rejection.

## Protected routes and sign-in

Since 4.1, use `SessionDeniedResponseFactory` with
`RequireAuthenticationMiddleware` on routes protected by a browser session.
First run `AuthenticationMiddleware` with `SessionCookieTransport` and
`SessionAuthenticationStrategy`. The application supplies its PSR-17
response factory and explicitly chooses the challenge supported by the client.

```php
use Componenta\Auth\Http\AuthenticationChallenge;
use Componenta\Auth\Http\Middleware\RequireAuthenticationMiddleware;
use Componenta\Auth\Session\Http\SessionDeniedResponseFactory;

$sessionDenied = new SessionDeniedResponseFactory(
    $responses,
    new AuthenticationChallenge('Session', ['realm' => 'admin']),
);
$requireSession = new RequireAuthenticationMiddleware($sessionDenied);
```

Missing credentials (`Unauthorized`) and unusable sessions
(`InvalidCredentials`) both return 401 with
`{"error":{"code":"authentication_required"}}`, `Cache-Control: no-store`
and the configured `WWW-Authenticate` header. The factory leaves cookies
untouched. No internal reason or session identifier is exposed.

Here `Session realm="admin"` is a private agreement with a same-origin HTTPS
client. It has no [IANA registration](https://www.iana.org/assignments/http-authschemes/).
On 401 the client starts the login flow, the browser carries the new session
cookie, and the client fetches a fresh CSRF token. Ignore unknown parameters,
disable caching on protected responses and avoid automatic replay of writes.
Choose an applicable challenge for each resource as required by
[RFC 9110 §15.5.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.2).
Only advertise Bearer when the resource accepts Bearer credentials.

The default fallback maps `rate_limited` to 429 and preserves `Retry-After`
for `RateLimited`. Other reasons, including insufficient assurance, get 403.
Pass a third `DeniedResponseFactoryInterface` argument to handle these other
reasons yourself. The fallback owns its response and any required headers.

Use a separate denial policy on public login routes. A wrong password should
leave the user on the login form. Permission failures and CSRF refusals stay
outside the session challenge so a 403 does not prompt another sign-in.

## Issue a CSRF token

Since 4.2, route `GET /csrf` to `AuthSessionCsrfTokenHandler` after
`AuthenticationMiddleware` and `$requireSession` above. Use the same
denial factory for both. Supply one persistent, random server key for
issuing and verifying CSRF tokens, separate from the session credential key.

```php
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfMiddleware;
use Componenta\Auth\Session\Http\Csrf\AuthSessionCsrfTokenHandler;

$getCsrf = new AuthSessionCsrfTokenHandler($responses, $csrfKey, $sessionDenied);
$protectWrites = new AuthSessionCsrfMiddleware($responses, $csrfKey);
```

The PSR-15 handler reads the trusted `AuthSession` and `IdentityInterface`
attributes from each request. It delegates existing refusals and rejects
missing or mismatched subjects through the configured denial factory.
Session authentication owns expiry, rotation and revocation checks.

On success the client receives `200`, `Cache-Control: no-store` and
`{"token":"…"}`. Keep the endpoint on the application's HTTPS origin.
Send the token in `X-CSRF-Token` on writes protected by `$protectWrites`.
Fetch a fresh token after sign-in or credential rotation. Keep tokens out
of URLs and logs. See the [OWASP CSRF prevention guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html#transmitting-csrf-tokens-in-synchronized-patterns).

## Session grant publication

`AuthSessionGrantPublisher` validates that a grant is current before publishing
it. Without a `CredentialTransportState` request attribute, it stores the
credential immediately and applies the response's non-caching headers.

When authentication middleware already owns a transport state, the publisher
queues the grant and its failure compensation in that state and returns the
unchanged response. The owning middleware publishes the queue after downstream
handling. This preserves publication order when a restored session is
reauthenticated in the same request: the newer generation supplies the final
cookie. A publication failure or terminal clear compensates only the exact
unpublished grant (UUID, subject, generation and bearer); it cannot revoke a
concurrently rotated successor. Infrastructure failures while checking grant
currency also trigger this compensation. Explicit logout still revokes the
whole session.

## Session activity

Idle lifetime is fail-safe. `AuthSessionActivityMiddleware` touches a session
only when the request attribute `SessionActivity::class` equals
`SessionActivity::Interactive`. Unclassified/background requests and 401/403
responses do not extend idle expiry.

The concrete cookie transports delegate host-only cookie extraction, value
publication and removal to `Componenta\Auth\Http\CredentialCookie`.
Credential-specific validation and lifetime decisions remain in this package.

The pre-authentication request-token header must be a dedicated application
field. Publisher and consumer reject invalid names and reserved protocol fields
(including Cookie, Set-Cookie, cache, authentication, framing, Content-*,
Access-Control-*, Proxy-* and Sec-* fields) case-insensitively. Configure the same
name on both boundaries, without colliding with other application headers.
Failures reading, writing or clearing the token header are sanitized
TransportException instances; malformed or missing client tokens retain their
InvalidPayloadException behavior.

Factor-management authorization re-reads the authoritative session after
account admission and CSRF validation. A revoked, rotated or expired session
is refused; proof freshness is checked again at the completion boundary.
This narrows the authorization-to-mutation race but does not replace a
transactional policy in an application requiring atomic authorization and
factor mutation across distinct persistence services.

### Logout failure semantics

Logout accepts only POST with a same-origin Origin header, or a same-origin
Referer when Origin is absent. This check also applies to stale credentials
and runs before any revocation. When the request URI reflects an internal
proxy origin, configure a LogoutRequestGuard with the public HTTPS origin.
On the logout route, use that guard as middleware before any automatic
remember-me restoration so rejected requests stop before authentication
state changes.

Logout attempts deferred-credential cancellation, revocation of the trusted
request session, and revocation of an unambiguously presented credential
independently, in that order. The first failure is propagated after the other
revocation paths have been attempted; a partial failure never produces a
successful logout response. A malformed or ambiguous Cookie field still raises
InvalidPayloadException and is never resolved using stale parsed parameters.

Session grant publication checks currency before staging and once more after
response preparation, before the response is returned to the caller. Deferred
assertions share the scope `AuthSessionGrant::class . ':' . session UUID`, so
only the last queued assertion for a session is evaluated at completion.
Failed completion compensates the queued grants by exact generation; an older
unpublished grant cannot revoke a newer generation. This narrows the race
before response return; it is not atomic with network emission or later
requests.
