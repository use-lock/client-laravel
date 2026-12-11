<?php
declare(strict_types=1);

namespace Lock\Laravel\Api;

use Closure;
use Illuminate\Auth\GuardHelpers;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Contracts\Auth\Guard;
use Illuminate\Contracts\Auth\UserProvider;
use Illuminate\Http\Request;
use Lock\Client\Auth\AccessToken;
use Lock\Client\Auth\OidcException;
use Lock\Client\Auth\ProviderException;
use Lock\Client\Realm;

/**
 * Authenticates requests by the Lock access token in their Authorization
 * header. An invalid token leaves the request unauthenticated; an unreachable
 * JWKS throws, since the token could not be judged.
 */
class LockTokenGuard implements Guard
{
    use GuardHelpers;

    private ?AccessToken $token = null;

    private bool $resolved = false;

    private bool $acting = false;

    /**
     * @param  Closure(): Realm  $realm  Resolved per validation, so a rebound realm applies.
     */
    public function __construct(
        private readonly Closure $realm,
        private readonly LockApi $api,
        private Request $request,
        private readonly ?UserProvider $users = null,
        private readonly ?string $audience = null,
    ) {}

    public function user(): ?Authenticatable
    {
        if (! $this->resolved) {
            $this->resolved = true;
            $this->token = $this->validateToken($this->request->bearerToken());
            $this->user = $this->token instanceof AccessToken ? $this->api->resolveUser($this->token, $this->users) : null;

            if (! $this->user instanceof Authenticatable) {
                $this->token = null;
            }
        }

        if ($this->token instanceof AccessToken) {
            $this->request->attributes->set(AccessToken::class, $this->token);
        }

        return $this->user;
    }

    /**
     * The validated access token of the authenticated request.
     */
    public function token(): ?AccessToken
    {
        $this->user();

        return $this->token;
    }

    /**
     * @param  array<string, mixed>  $credentials  The bearer token under `token`.
     */
    public function validate(array $credentials = []): bool
    {
        $token = $credentials['token'] ?? null;

        return is_string($token) && $this->validateToken($token) instanceof AccessToken;
    }

    /**
     * A new request is authenticated by its own token, unless a test is acting as a user.
     */
    public function setRequest(Request $request): static
    {
        $this->request = $request;

        if (! $this->acting) {
            $this->forgetUser();
        }

        return $this;
    }

    public function forgetUser(): static
    {
        $this->user = null;
        $this->token = null;
        $this->resolved = false;
        $this->acting = false;

        return $this;
    }

    /**
     * Keeps $user across requests, as Laravel's actingAs() expects. The
     * request carries no access token unless one comes from actingAs().
     */
    public function setUser(Authenticatable $user): static
    {
        $this->user = $user;
        $this->token = null;
        $this->resolved = true;
        $this->acting = true;

        return $this;
    }

    public function actingAs(AccessToken $token, Authenticatable $user): static
    {
        $this->setUser($user);
        $this->token = $token;

        return $this;
    }

    private function validateToken(?string $bearer): ?AccessToken
    {
        if ($bearer === null || $bearer === '') {
            return null;
        }

        try {
            return ($this->realm)()->accessTokens($this->audience)->validate($bearer);
        } catch (ProviderException $e) {
            throw $e;
        } catch (OidcException) {
            return null;
        }
    }
}
