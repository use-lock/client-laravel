<?php

declare(strict_types=1);

use Illuminate\Support\Facades\Route;
use Lock\Laravel\Support\Facades\LockApi;
use Lock\Laravel\Support\Facades\OidcClient;

beforeEach(function (): void {
    config()->set('auth.guards.api', ['driver' => 'lock']);
    $this->fake = OidcClient::fake();

    Route::middleware(['auth:api', 'lock.scopes:orders:read,orders:write'])->get('/all-scopes', fn (): string => 'ok');
    Route::middleware(['auth:api', 'lock.scope:orders:read,orders:admin'])->get('/any-scope', fn (): string => 'ok');
    Route::middleware(['auth:api', 'lock.tenant'])->get('/tenant', fn (): string => 'ok');
    Route::middleware(['auth:api', 'lock.tenant:acme'])->get('/tenant-acme', fn (): string => 'ok');
    Route::middleware(['auth:api', 'lock.tenant:{tenant}'])->get('/tenants/{tenant}', fn (): string => 'ok');
    Route::middleware(['auth:api', 'lock.tenant-role:owner,admin'])->get('/tenant-admin', fn (): string => 'ok');
    Route::middleware('lock.scope:orders:read')->get('/unguarded', fn (): string => 'ok');
});

/**
 * @param  list<string>  $roles
 * @return array<string, mixed>
 */
function tenantClaims(string $slug = 'acme', array $roles = ['member']): array
{
    return ['tenant' => ['id' => "tnt-{$slug}", 'slug' => $slug, 'name' => ucfirst($slug)], 'tenant_roles' => $roles];
}

it('requires every listed scope', function (array $scopes, int $status): void {
    $this->withToken($this->fake->accessToken(['scopes' => $scopes]))->getJson('/all-scopes')->assertStatus($status);
})->with([
    'both' => [['orders:read', 'orders:write'], 200],
    'one' => [['orders:read'], 403],
    'none' => [[], 403],
]);

it('requires any listed scope', function (array $scopes, int $status): void {
    $this->withToken($this->fake->accessToken(['scopes' => $scopes]))->getJson('/any-scope')->assertStatus($status);
})->with([
    'read' => [['orders:read'], 200],
    'admin' => [['orders:admin'], 200],
    'other' => [['profile'], 403],
]);

it('requires an active tenant', function (): void {
    $this->withToken($this->fake->accessToken(tenantClaims()))->getJson('/tenant')->assertOk();
    $this->withToken($this->fake->accessToken())->getJson('/tenant')->assertForbidden();
});

it('restricts the tenant to the listed slugs or a route parameter', function (): void {
    $this->withToken($this->fake->accessToken(tenantClaims('acme')))->getJson('/tenant-acme')->assertOk();
    $this->withToken($this->fake->accessToken(tenantClaims('globex')))->getJson('/tenant-acme')->assertForbidden();
    $this->withToken($this->fake->accessToken(tenantClaims('globex')))->getJson('/tenants/globex')->assertOk();
    $this->withToken($this->fake->accessToken(tenantClaims('globex')))->getJson('/tenants/acme')->assertForbidden();
});

it('requires a role in the active tenant', function (): void {
    $this->withToken($this->fake->accessToken(tenantClaims(roles: ['owner'])))->getJson('/tenant-admin')->assertOk();
    $this->withToken($this->fake->accessToken(tenantClaims(roles: ['member'])))->getJson('/tenant-admin')->assertForbidden();
});

it('answers 401 when no lock guard authenticated the request', function (): void {
    $this->getJson('/unguarded')->assertUnauthorized();
});

it('accepts an actingAs token in place of a signed one', function (): void {
    LockApi::actingAs(scopes: ['orders:read', 'orders:write'], claims: tenantClaims(roles: ['admin']), guard: 'api');

    $this->getJson('/all-scopes')->assertOk();
    $this->getJson('/tenant-admin')->assertOk();
    $this->getJson('/tenants/acme')->assertOk();
    $this->getJson('/any-scope')->assertOk();
});
