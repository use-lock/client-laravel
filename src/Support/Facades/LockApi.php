<?php
declare(strict_types=1);

namespace Lock\Laravel\Support\Facades;

use Illuminate\Support\Facades\Facade;

/**
 * @method static void resolveUsersUsing(\Closure|null $callback)
 * @method static \Lock\Client\Auth\AccessToken|null token(\Illuminate\Http\Request|null $request = null)
 * @method static \Lock\Client\Auth\AccessToken actingAs(\Illuminate\Contracts\Auth\Authenticatable|null $user = null, array<int, string> $scopes = [], array<string, mixed> $claims = [], string|null $guard = null)
 *
 * @see \Lock\Laravel\Api\LockApi
 */
class LockApi extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return \Lock\Laravel\Api\LockApi::class;
    }
}
