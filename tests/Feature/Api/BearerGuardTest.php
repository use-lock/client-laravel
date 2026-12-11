<?php

declare(strict_types=1);

use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;
use Lock\Client\Auth\AccessToken;
use Lock\Client\Auth\ProviderException;
use Lock\Client\Realm;
use Lock\Laravel\Api\LockTokenGuard;
use Lock\Laravel\Api\TokenUser;
use Lock\Laravel\Support\Facades\LockApi;
use Lock\Laravel\Support\Facades\OidcClient;
use Lock\Laravel\Support\Testing\OidcClientFake;
use Workbench\App\Models\User;

beforeEach(function (): void {
    config()->set('auth.guards.api', ['driver' => 'lock']);
    config()->set('auth.guards.api-users', ['driver' => 'lock', 'provider' => 'users']);
    config()->set('auth.guards.api-resource', ['driver' => 'lock', 'audience' => 'https://api.example.com']);

    $this->fake = OidcClient::fake();

    foreach (['api', 'api-users', 'api-resource'] as $guard) {
        Route::get("/{$guard}/me", function (Request $request): JsonResponse {
            /** @var Authenticatable|null $user Larastan would read the users provider's model. */
            $user = $request->user();

            return response()->json([
                'id' => $user?->getAuthIdentifier(),
                'class' => $user === null ? null : $user::class,
                'tenant' => LockApi::token()?->tenant?->slug,
                'token_on_user' => $user !== null && method_exists($user, 'lockToken') ? $user->lockToken()?->subject : null,
            ]);
        })->middleware("auth:{$guard}");
    }
});

it('authenticates a valid bearer token as a TokenUser without a provider', function (): void {
    $token = $this->fake->accessToken([
        'sub' => 'user-42',
        'tenant' => ['id' => 'tnt-1', 'slug' => 'acme', 'name' => 'Acme'],
        'tenant_roles' => ['owner'],
    ]);

    $this->withToken($token)->getJson('/api/me')
        ->assertOk()
        ->assertExactJson(['id' => 'user-42', 'class' => TokenUser::class, 'tenant' => 'acme', 'token_on_user' => 'user-42']);
});

it('rejects requests without a valid token', function (array $headers): void {
    $this->getJson('/api/me', $headers)->assertUnauthorized();
})->with([
    'no header' => [[]],
    'garbage' => [['Authorization' => 'Bearer not-a-jwt']],
]);

it('rejects tokens that fail validation', function (Closure $token): void {
    $this->withToken($token($this->fake))->getJson('/api/me')->assertUnauthorized();
})->with([
    'expired' => [fn (OidcClientFake $fake): string => $fake->accessToken(['exp' => time() - 3600])],
    'other audience' => [fn (OidcClientFake $fake): string => $fake->accessToken(['aud' => 'https://other.example.com'])],
    'id token' => [fn (OidcClientFake $fake): string => $fake->idToken()],
]);

it('rejects a token signed with another key', function (): void {
    $this->withToken($this->fake->withInvalidSignature()->accessToken())->getJson('/api/me')->assertUnauthorized();
});

it('resolves users through the guard provider and hands them the token', function (): void {
    $user = User::create(['name' => 'M', 'email' => 'm@example.com', 'password' => 'secret']);

    $this->withToken($this->fake->accessToken(['sub' => $user->getKey()]))->getJson('/api-users/me')
        ->assertOk()
        ->assertJson(['id' => $user->getKey(), 'class' => User::class, 'token_on_user' => $user->getKey()]);

    $this->withToken($this->fake->accessToken(['sub' => 'unknown']))->getJson('/api-users/me')->assertUnauthorized();
});

it('authenticates machine tokens as a TokenUser even with a provider', function (): void {
    $token = $this->fake->accessToken(['sub' => 'worker', 'client_id' => 'worker']);

    $this->withToken($token)->getJson('/api-users/me')
        ->assertOk()
        ->assertJson(['id' => 'worker', 'class' => TokenUser::class]);
});

it('lets the application resolve users itself', function (): void {
    $user = User::create(['name' => 'M', 'email' => 'm@example.com', 'password' => 'secret']);
    LockApi::resolveUsersUsing(fn (AccessToken $token): ?User => $token->claim('email') === 'm@example.com' ? $user : null);

    $this->withToken($this->fake->accessToken(['email' => 'm@example.com']))->getJson('/api/me')
        ->assertOk()
        ->assertJson(['id' => $user->getKey(), 'class' => User::class]);

    $this->withToken($this->fake->accessToken(['email' => 'x@example.com']))->getJson('/api/me')->assertUnauthorized();

    LockApi::resolveUsersUsing(null);
});

it('checks the audience configured for the guard', function (): void {
    $this->withToken($this->fake->accessToken())->getJson('/api-resource/me')->assertUnauthorized();
    $this->withToken($this->fake->accessToken(['aud' => 'https://api.example.com']))->getJson('/api-resource/me')->assertOk();
});

it('falls back to the configured API audience', function (): void {
    config()->set('oidc-client.api.audience', 'https://api.example.com');

    $this->withToken($this->fake->accessToken(['aud' => 'https://api.example.com']))->getJson('/api/me')->assertOk();
});

it('authenticates each request by its own token', function (): void {
    $this->withToken($this->fake->accessToken(['sub' => 'first']))->getJson('/api/me')->assertJson(['id' => 'first']);
    $this->withToken($this->fake->accessToken(['sub' => 'second']))->getJson('/api/me')->assertJson(['id' => 'second']);
});

it('throws when the JWKS cannot be fetched', function (): void {
    $token = $this->fake->accessToken();
    config()->set('oidc-client.issuer', 'https://down.example.com');
    app()->forgetInstance(Realm::class);
    Http::fake(['https://down.example.com/*' => Http::response('', 503)]);

    $guard = Auth::guard('api');
    assert($guard instanceof LockTokenGuard);
    $guard->setRequest(Request::create('/', server: ['HTTP_AUTHORIZATION' => 'Bearer '.$token]));

    expect(fn (): ?Authenticatable => $guard->user())->toThrow(ProviderException::class);
});

it('validates credentials without logging in', function (): void {
    $guard = Auth::guard('api');

    expect($guard)->toBeInstanceOf(LockTokenGuard::class)
        ->and($guard->validate(['token' => $this->fake->accessToken()]))->toBeTrue()
        ->and($guard->validate(['token' => 'nope']))->toBeFalse()
        ->and($guard->validate([]))->toBeFalse();
});

it('keeps a user set through Laravel actingAs across requests', function (): void {
    $user = User::create(['name' => 'M', 'email' => 'm@example.com', 'password' => 'secret']);

    $this->actingAs($user, 'api')->getJson('/api/me')->assertOk()->assertJson(['id' => $user->getKey(), 'tenant' => null]);
    $this->getJson('/api/me')->assertOk()->assertJson(['id' => $user->getKey()]);
});

it('acts as a TokenUser with scopes and tenant claims', function (): void {
    $token = LockApi::actingAs(scopes: ['orders:read'], claims: ['tenant' => ['id' => 't', 'slug' => 'acme', 'name' => 'Acme']], guard: 'api');

    expect($token->hasScope('orders:read'))->toBeTrue();
    $this->getJson('/api/me')->assertOk()->assertJson(['class' => TokenUser::class, 'tenant' => 'acme']);
});
