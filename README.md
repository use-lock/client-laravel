# use-lock/client-laravel

Laravel integration for [Lock](https://github.com/use-lock/lock). It signs users in
through a Lock realm, protects APIs with Lock access tokens, handles back-channel
logout and obtains API tokens. The
protocol work (authorization code flow with PKCE, token grants and token validation)
is done by [use-lock/client-php](https://github.com/use-lock/client-php). The package
works with Lock only, not with other OpenID Connect providers.

Requires PHP 8.5 and Laravel 13.

## Installation

```bash
composer require use-lock/client-laravel
php artisan vendor:publish --tag=oidc-client-config
```

## Configuration

Register a client in your Lock realm with the callback URL of your application, for
example `https://app.example.com/login/callback`, and any post-logout redirect URL.
Then configure the application:

```dotenv
OIDC_ENABLED=true
OIDC_ISSUER=https://id.example.com
OIDC_CLIENT_ID=your-client-id
OIDC_CLIENT_SECRET=your-client-secret
OIDC_TOKEN_ENDPOINT_AUTH_METHOD=client_secret_post
OIDC_REDIRECT_URI=https://app.example.com/login/callback
OIDC_HOME=/dashboard
OIDC_POST_LOGOUT_REDIRECT_URI=https://app.example.com
```

| Key | Env | Default | Purpose |
| --- | --- | --- | --- |
| `enabled` | `OIDC_ENABLED` | `false` | Registers the routes below |
| `issuer` | `OIDC_ISSUER` | | The realm URL |
| `client_id` | `OIDC_CLIENT_ID` | | |
| `client_secret` | `OIDC_CLIENT_SECRET` | | Omit for public clients |
| `token_endpoint_auth_method` | `OIDC_TOKEN_ENDPOINT_AUTH_METHOD` | `client_secret_post` | `client_secret_post` or `client_secret_basic`, as registered for the client |
| `redirect_uri` | `OIDC_REDIRECT_URI` | the `login.callback` route | |
| `scopes` | | `openid profile email` | Add `offline_access` for refresh tokens if the realm requires it |
| `login_guard` | `OIDC_LOGIN_GUARD` | `web` | Must be a session guard |
| `redirect_after_login` | `OIDC_HOME` | `/dashboard` | Used when there is no intended URL |
| `post_logout_redirect_uri` | `OIDC_POST_LOGOUT_REDIRECT_URI` | | |
| `backchannel_logout.*` | `OIDC_BACKCHANNEL_LOGOUT_*` | disabled | See below |
| `api.audience` | `OIDC_API_AUDIENCE` | the issuer | Audience access tokens must carry, see [Protect an API](#protect-an-api) |

The container binds a `Lock\Client\Realm` built from this configuration. It uses the
default cache store for signing keys and client credentials tokens, and sends its
requests through Laravel's HTTP client, so `Http::fake()` applies to them.

When enabled, these routes are registered:

| Method | Path | Name |
| --- | --- | --- |
| GET | `/login` | `login` |
| GET | `/login/callback` | `login.callback` |
| POST | `/logout` | `logout` |
| POST | `/oidc/backchannel-logout` | `oidc.backchannel-logout` (opt-in) |

Login, callback and logout use the `web` middleware group; send a CSRF token with
logout requests. Login and logout answer Inertia requests with an external redirect.
Every protocol failure throws `Lock\Client\Auth\OidcException`; the callback reports
it and redirects to `login` with an `oidc` error.

## Resolve local users

By default, the guard's user provider looks up the user by the ID token's `sub`
claim. To map users yourself, register a resolver in a service provider's `boot()`
method and return an `Authenticatable` or `null` to reject the login:

```php
use App\Models\User;
use Lock\Laravel\Support\Facades\OidcClient;

OidcClient::resolveUsersUsing(
    fn (string $subject, array $claims): ?User => User::firstWhere('lock_subject', $subject),
);
```

## Protect an API

The `lock` guard driver authenticates requests by the Lock access token in their
`Authorization: Bearer` header. It validates the token against the realm's signing
keys (type `at+jwt`, RS256 signature, issuer, audience, expiry), so the application
needs no JWT code and no call to Lock per request. Only `OIDC_ISSUER` is required;
`OIDC_ENABLED` and the client credentials are not.

```php
// config/auth.php
'guards' => [
    'api' => [
        'driver' => 'lock',
        'provider' => 'users',                     // optional, see below
        'audience' => 'https://api.example.com',   // optional, see below
    ],
],
```

```php
Route::middleware(['auth:api', 'lock.scopes:orders:read'])->get('/orders', ...);
```

Tokens must be aimed at the guard's `audience`, else at `OIDC_API_AUDIENCE`, else at
the issuer (Lock's default `aud`). Register your API as a resource in Lock and request
tokens with that `resource` to give it its own audience.

**Users.** Without a `provider`, the user is a `Lock\Laravel\Api\TokenUser` built from
the token alone, so the API needs no users table. With a `provider`, the user is
looked up by the token's `sub`; an unknown user is rejected. Machine tokens (client
credentials, where `sub` is the client id) always yield a `TokenUser`; check
`$user->isMachine()`. To map users yourself:

```php
use Lock\Client\Auth\AccessToken;
use Lock\Laravel\Support\Facades\LockApi;

LockApi::resolveUsersUsing(fn (AccessToken $token): ?User => User::firstWhere('lock_subject', $token->subject));
```

**The token.** `LockApi::token()` returns the request's validated
`Lock\Client\Auth\AccessToken`. Add the `Lock\Laravel\Api\Concerns\HasLockToken`
trait to your user model to reach it as `$user->lockToken()`; `TokenUser` has it too.

```php
$token = LockApi::token();

$token->subject;
$token->scopes;                 // ['openid', 'orders:read', 'tenant:acme']
$token->hasScope('orders:read');
$token->roles;                  // realm roles
$token->tenant?->slug;          // active tenant {id, slug, name}, null outside tenancy
$token->tenantRoles;            // roles in the active tenant
$token->hasTenantRole('owner');
$token->claim('custom');
```

**Middleware.** Put these after `auth:<guard>`:

| Middleware | Passes when |
| --- | --- |
| `lock.scopes:a,b` | the token has every listed scope |
| `lock.scope:a,b` | the token has at least one listed scope |
| `lock.tenant` | the token has an active tenant |
| `lock.tenant:acme,globex` | the active tenant is one of these slugs |
| `lock.tenant:{tenant}` | the active tenant's slug equals the `tenant` route parameter |
| `lock.tenant-role:owner,admin` | the token has one of these roles in the active tenant |

A missing token answers 401, a missing scope, tenant or role 403.

An invalid or expired token leaves the request unauthenticated. If the signing keys
cannot be fetched, the guard throws `Lock\Client\Auth\ProviderException`. Validation
is stateless: a token revoked at Lock stays valid until it expires.

**Tests.** `LockApi::actingAs()` authenticates the next requests without signing a token:

```php
LockApi::actingAs($user, scopes: ['orders:read'], claims: [
    'tenant' => ['id' => 't-1', 'slug' => 'acme', 'name' => 'Acme'],
    'tenant_roles' => ['owner'],
], guard: 'api');
```

To exercise the whole validation, mint a signed token with the fake realm:
`$this->withToken(OidcClient::fake()->accessToken(['scopes' => ['orders:read']]))`.

## Back-channel logout

Set `OIDC_BACKCHANNEL_LOGOUT_ENABLED=true` and register
`https://app.example.com/oidc/backchannel-logout` as the client's back-channel logout
URL. The endpoint destroys the session recorded for the token's `sid`, and a
middleware appended to the `web` group logs out other sessions with that `sid` on
their next request. Each logout token `jti` is accepted once.

Use a cache shared by all application instances, and set
`OIDC_BACKCHANNEL_LOGOUT_RETENTION` (minutes) at least as high as the session
lifetime. If you disable `backchannel_logout.auto_middleware`, add
`oidc-client.enforce-logout` to your session routes yourself.

## API tokens

```php
use Lock\Laravel\Tokens\ApiTokenBroker;

$broker = app(ApiTokenBroker::class);

// Exchange the logged-in user's access token for another audience.
$token = $broker->userToken(audience: 'https://api.example.com', scopes: ['profile']);

// A client credentials token, without a login session.
$token = $broker->machineToken(audience: 'https://api.example.com');

$token->accessToken;
```

Both return a `Lock\Client\Auth\TokenSet` with the access token, expiry and granted
scopes. The user token exchange renews expired session tokens with the refresh token
and caches exchanged tokens in the session; `forget()` clears them. Machine tokens
are cached in the application cache.

A failed grant throws `Lock\Client\Auth\ProviderException`. Check `isTransient()`
before discarding the session: it is true when the provider could not be reached,
failed, or throttled the request, and false when it rejected the grant (its `status`
and OAuth `error` tell which).

## Testing your application

```php
use Lock\Laravel\Support\Facades\OidcClient;

$fake = OidcClient::fake();
$user = User::factory()->create();

$this->withSession($fake->callbackContext())
    ->get($fake->loginAs($user))
    ->assertRedirect('/dashboard');

$fake->assertCodeExchanged()->assertLoggedIn($user);
```

The fake signs real test tokens and stubs the realm's JWKS, token and logout
endpoints. Other outbound requests fail. Enable the package routes in your test
configuration.

## Development

```bash
composer check   # Pint, PHPStan, Rector and Pest
composer fix     # Rector and Pint
```

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT.
