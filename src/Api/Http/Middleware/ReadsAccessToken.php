<?php
declare(strict_types=1);

namespace Lock\Laravel\Api\Http\Middleware;

use Illuminate\Auth\AuthenticationException;
use Illuminate\Http\Request;
use Lock\Client\Auth\AccessToken;

/**
 * The token a `lock` guard validated earlier in the stack (`auth:<guard>`).
 */
trait ReadsAccessToken
{
    private function accessToken(Request $request): AccessToken
    {
        $token = $request->attributes->get(AccessToken::class);

        if (! $token instanceof AccessToken) {
            throw new AuthenticationException('Unauthenticated.');
        }

        return $token;
    }
}
