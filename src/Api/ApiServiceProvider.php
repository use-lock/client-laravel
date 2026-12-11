<?php
declare(strict_types=1);

namespace Lock\Laravel\Api;

use Illuminate\Auth\AuthManager;
use Illuminate\Contracts\Foundation\Application;
use Illuminate\Routing\Router;
use Illuminate\Support\ServiceProvider;
use Lock\Client\Realm;
use Lock\Laravel\Api\Http\Middleware\CheckForAnyScope;
use Lock\Laravel\Api\Http\Middleware\CheckScopes;
use Lock\Laravel\Api\Http\Middleware\RequireTenant;
use Lock\Laravel\Api\Http\Middleware\RequireTenantRole;

class ApiServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->app->singleton(LockApi::class);
    }

    public function boot(): void
    {
        $this->app->make(AuthManager::class)->extend('lock', $this->createGuard(...));

        $router = $this->app->make(Router::class);
        $router->aliasMiddleware('lock.scopes', CheckScopes::class);
        $router->aliasMiddleware('lock.scope', CheckForAnyScope::class);
        $router->aliasMiddleware('lock.tenant', RequireTenant::class);
        $router->aliasMiddleware('lock.tenant-role', RequireTenantRole::class);
    }

    /**
     * The `lock` driver's creator, called by the AuthManager.
     *
     * @param  array<string, mixed>  $config  The guard's entry in `auth.guards`.
     */
    public function createGuard(Application $app, string $name, array $config): LockTokenGuard
    {
        $audience = $config['audience'] ?? config('oidc-client.api.audience');
        $provider = $config['provider'] ?? null;

        $guard = new LockTokenGuard(
            fn (): Realm => $app->make(Realm::class),
            $app->make(LockApi::class),
            $app->make('request'),
            is_string($provider) ? $app->make(AuthManager::class)->createUserProvider($provider) : null,
            is_string($audience) && $audience !== '' ? $audience : null,
        );

        $app->refresh('request', $guard, 'setRequest');

        return $guard;
    }
}
