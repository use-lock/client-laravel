# Changelog

## [0.4.0](https://github.com/use-lock/client-laravel/compare/0.3.0...0.4.0) (2026-12-11)


### Features

* add the lock bearer guard for APIs ([#6](https://github.com/use-lock/client-laravel/issues/6)) ([8138662](https://github.com/use-lock/client-laravel/commit/81386623ec58df726adef778dd1e0da33e98ec5f))

## [0.3.0](https://github.com/use-lock/client-laravel/compare/0.2.0...0.3.0) (2026-09-25)


### Features

* require use-lock/client-php 0.2 ([#3](https://github.com/use-lock/client-laravel/issues/3)) ([5c763d1](https://github.com/use-lock/client-laravel/commit/5c763d16aaed0a74c1cd030dbb8bc7ce31831259))

## [0.2.0](https://github.com/use-lock/client-laravel/compare/0.1.0...0.2.0) (2026-09-16)


### ⚠ BREAKING CHANGES

* errors throw Lock\Client\Auth\OidcException. ApiTokenBroker exposes userToken() and machineToken(), both returning a TokenSet, without extension parameters or per-call client credentials. The discovery_cache_ttl and leeway options are gone, token_endpoint_auth_method is new, and only RS256 tokens are accepted. OidcClientFake drops withoutEndSessionEndpoint().

### Features

* build on use-lock/client-php ([736cb32](https://github.com/use-lock/client-laravel/commit/736cb32a89258c3cefbabcfe814c3ebde47a77c7))

## 0.1.0 (2026-09-13)


### Initial release

* initial commit ([3bc698b](https://github.com/use-lock/client-laravel/commit/3bc698b1d83e468df63ff032484f5296377ed9e8))
