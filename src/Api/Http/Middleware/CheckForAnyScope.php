<?php
declare(strict_types=1);

namespace Lock\Laravel\Api\Http\Middleware;

use Closure;
use Illuminate\Auth\Access\AuthorizationException;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Requires at least one listed scope on the access token: `lock.scope:orders:read,orders:admin`.
 */
class CheckForAnyScope
{
    use ReadsAccessToken;

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$scopes): Response
    {
        if (! $this->accessToken($request)->hasAnyScope(...$scopes)) {
            throw new AuthorizationException('The access token lacks a required scope.');
        }

        return $next($request);
    }
}
