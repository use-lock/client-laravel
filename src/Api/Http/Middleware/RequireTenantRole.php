<?php
declare(strict_types=1);

namespace Lock\Laravel\Api\Http\Middleware;

use Closure;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Http\Request;
use Lock\Client\Auth\Tenant;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires at least one of the listed roles in the token's active tenant:
 * `lock.tenant-role:owner,admin`.
 */
class RequireTenantRole
{
    use ReadsAccessToken;

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $token = $this->accessToken($request);

        if (! $token->tenant instanceof Tenant || array_intersect($roles, $token->tenantRoles) === []) {
            throw new AuthorizationException('The access token lacks a required tenant role.');
        }

        return $next($request);
    }
}
