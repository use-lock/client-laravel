<?php
declare(strict_types=1);

namespace Workbench\App\Models;

use Illuminate\Database\Eloquent\Concerns\HasUuids;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Lock\Laravel\Api\Concerns\HasLockToken;

class User extends Authenticatable
{
    use HasLockToken;
    use HasUuids;

    protected $guarded = [];
}
