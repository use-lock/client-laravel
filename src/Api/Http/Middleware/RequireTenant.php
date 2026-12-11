<?php
declare(strict_types=1);

namespace Lock\Laravel\Api\Http\Middleware;

use Closure;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Http\Request;
use Lock\Client\Auth\Tenant;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires an active tenant on the access token: `lock.tenant`. With slugs
 * (`lock.tenant:acme,globex`) it must be one of them; with `{param}` it must
 * match that route parameter (`lock.tenant:{tenant}`).
 */
class RequireTenant
{
    use ReadsAccessToken;

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$slugs): Response
    {
        $tenant = $this->accessToken($request)->tenant;

        if (! $tenant instanceof Tenant) {
            throw new AuthorizationException('The access token has no active tenant.');
        }

        $allowed = array_map(fn (string $slug): string => $this->resolveSlug($request, $slug), $slugs);

        if ($allowed !== [] && ! in_array($tenant->slug, $allowed, true)) {
            throw new AuthorizationException('The access token is bound to another tenant.');
        }

        return $next($request);
    }

    private function resolveSlug(Request $request, string $slug): string
    {
        if (! str_starts_with($slug, '{') || ! str_ends_with($slug, '}')) {
            return $slug;
        }

        $value = $request->route(substr($slug, 1, -1));

        return is_scalar($value) ? (string) $value : '';
    }
}
