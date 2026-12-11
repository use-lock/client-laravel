<?php
declare(strict_types=1);

namespace Lock\Laravel\Api;

use Illuminate\Contracts\Auth\Authenticatable;
use Lock\Client\Auth\AccessToken;

/**
 * The user of a bearer token, built from its claims alone: for APIs without
 * local users and for machine (client credentials) tokens.
 */
final readonly class TokenUser implements Authenticatable
{
    public function __construct(public AccessToken $token) {}

    public function lockToken(): AccessToken
    {
        return $this->token;
    }

    public function isMachine(): bool
    {
        return $this->token->isMachineToken();
    }

    public function getAuthIdentifierName(): string
    {
        return 'sub';
    }

    public function getAuthIdentifier(): string
    {
        return $this->token->subject;
    }

    public function getAuthPasswordName(): string
    {
        return 'password';
    }

    public function getAuthPassword(): string
    {
        return '';
    }

    public function getRememberToken(): string
    {
        return '';
    }

    /**
     * @param  string  $value
     */
    public function setRememberToken($value): void {}

    public function getRememberTokenName(): string
    {
        return '';
    }
}
