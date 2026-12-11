<?php
declare(strict_types=1);

namespace Lock\Laravel\Api\Concerns;

use Lock\Client\Auth\AccessToken;

/**
 * For user models authenticated by the `lock` guard: the guard hands the
 * validated access token to the resolved user.
 */
trait HasLockToken
{
    private ?AccessToken $lockAccessToken = null;

    public function lockToken(): ?AccessToken
    {
        return $this->lockAccessToken;
    }

    public function withLockToken(AccessToken $token): static
    {
        $this->lockAccessToken = $token;

        return $this;
    }
}
