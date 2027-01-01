# Changelog

## v4.2.0

- Added the PSR-15 `Csrf\AuthSessionCsrfTokenHandler` for protected GET routes. It returns a non-cacheable JSON token for the current authenticated session and credential generation.
- The handler shares the CSRF middleware key and the protected route's denial factory. It honors existing refusals and requires a session belonging to the authenticated user.

## v4.1.0

- Added `SessionDeniedResponseFactory` for protected routes. Missing and unusable sessions share a 401 response and an explicit `WWW-Authenticate` challenge.
- Added default handling for rate limits and other refusals, with an optional application fallback.
- Requires `componenta/auth-http ^2.3`. Existing middleware and cookie transports keep their previous behavior.

## v2.0.1

Compatibility patch for CSRF v3 response decoration.

### Fixed
- `FactorManagementGuard` no longer treats PSR-7 response object identity as the signal that CSRF validation succeeded.
- CSRF acceptance is now determined by whether the guarded downstream handler was invoked.
- The guard remains compatible when `componenta/http-csrf-middleware` decorates an accepted response, including the `Vary` fields added in CSRF v3.0.1.

### Verification
- PHP 8.4 and 8.5 with the current `componenta/http-csrf-middleware ^3.0` dependency.
- Composer security audit.
- PHPStan level max over source and tests: 0 errors.
- PHPUnit: 82 tests / 194 assertions.
- Infection mutation coverage 100%, covered-code MSI 90%.

## v2.0.0

Breaking coordinated release for the CSRF v3 browser security contract.

### Security
- Requires `componenta/http-csrf-middleware ^3.0`.
- Factor-management browser requests now follow the CSRF v3 fail-closed Origin/Referer model.
- Missing source-origin metadata on unsafe factor-management requests is rejected instead of silently accepted.
- Auth-session CSRF key and session identity are redacted from debug output.

### Compatibility
- The `dev-main` branch alias is now `2.0.x-dev`.
- Requires `psr/http-factory ^1.1`.
- Test PSR-7 implementation floor is `nyholm/psr7 ^1.8.2`.
- Applications must send browser Origin/Referer metadata for unsafe CSRF-protected requests or explicitly configure compatibility behavior in the underlying CSRF middleware where appropriate.

### Testing
- PHPStan level max now covers both `src` and `tests`.
- Test anti-patterns were removed: tautological assertions were replaced with contract assertions and input variations use data providers.
- CI passes on PHP 8.4 and 8.5 against the released CSRF v3 dependency.
