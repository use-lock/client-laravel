<?php
declare(strict_types=1);

namespace Lock\Laravel\Api;

use Closure;
use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use InvalidArgumentException;
use Lock\Client\Auth\AccessToken;

/**
 * Seams of the `lock` bearer guard: user resolution, the current request's
 * access token and a shortcut for tests.
 */
class LockApi
{
    /**
     * @var (Closure(AccessToken): (Authenticatable|null))|null
     */
    private ?Closure $resolveUsersUsing = null;

    public function __construct(private readonly AuthManager $auth) {}

    /**
     * Replaces the default resolution (provider lookup by `sub`, or a TokenUser).
     *
     * @param  Closure(AccessToken): (Authenticatable|null)  $callback
     */
    public function resolveUsersUsing(?Closure $callback): void
    {
        $this->resolveUsersUsing = $callback;
    }

    /**
     * A user token resolves through the guard's provider when it has one. A
     * machine token, or a guard without a provider, yields a TokenUser.
     */
    public function resolveUser(AccessToken $token, ?UserProvider $provider): ?Authenticatable
    {
        if ($this->resolveUsersUsing instanceof Closure) {
            $user = ($this->resolveUsersUsing)($token);
        } elseif ($provider instanceof UserProvider && ! $token->isMachineToken()) {
            $user = $provider->retrieveById($token->subject);
        } else {
            $user = new TokenUser($token);
        }

        if ($user !== null && method_exists($user, 'withLockToken')) {
            $user->withLockToken($token);
        }

        return $user;
    }

    /**
     * The validated access token of the request, once a `lock` guard has authenticated it.
     */
    public function token(?Request $request = null): ?AccessToken
    {
        $token = ($request ?? request())->attributes->get(AccessToken::class);

        return $token instanceof AccessToken ? $token : null;
    }

    /**
     * Authenticates the next requests as $user (a TokenUser when null) with a
     * token built from $claims, without signing or validating anything.
     *
     * @param  list<string>  $scopes
     * @param  array<string, mixed>  $claims  Merged over the defaults, e.g. `tenant` and `tenant_roles`.
     */
    public function actingAs(?Authenticatable $user = null, array $scopes = [], array $claims = [], ?string $guard = null): AccessToken
    {
        $guard ??= (string) config('auth.defaults.guard');
        $instance = $this->auth->guard($guard);

        if (! $instance instanceof LockTokenGuard) {
            throw new InvalidArgumentException("The [{$guard}] guard does not use the lock driver.");
        }

        $issuer = rtrim((string) config('oidc-client.issuer'), '/');

        $token = AccessToken::fromClaims('lock-api-test-token', [
            'iss' => $issuer,
            'sub' => $user instanceof Authenticatable ? (string) $user->getAuthIdentifier() : 'lock-api-test-user',
            'aud' => [$issuer],
            'client_id' => (string) (config('oidc-client.client_id') ?: 'lock-api-test-client'),
            'iat' => time(),
            'exp' => time() + 3600,
            'scope' => implode(' ', $scopes),
            ...$claims,
        ]);

        if ($user instanceof Authenticatable && method_exists($user, 'withLockToken')) {
            $user->withLockToken($token);
        }

        $instance->actingAs($token, $user ?? new TokenUser($token));
        $this->auth->shouldUse($guard);

        return $token;
    }
}
