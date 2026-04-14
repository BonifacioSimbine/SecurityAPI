<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Support\Facades\Hash;

class MfaChallenge extends Model
{
    use HasFactory;

    protected $fillable = [
        'user_id',
        'challenge_hash',
        'code_hash',
        'device_name',
        'ip_address',
        'user_agent',
        'expires_at',
        'verified_at',
        'consumed_at',
    ];

    protected $casts = [
        'expires_at' => 'datetime',
        'verified_at' => 'datetime',
        'consumed_at' => 'datetime',
    ];

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function isExpired(): bool
    {
        return $this->expires_at !== null && $this->expires_at->isPast();
    }

    public function isConsumed(): bool
    {
        return $this->consumed_at !== null;
    }

    public static function hashValue(string $value): string
    {
        return hash('sha256', $value);
    }

    public static function hashCode(string $code): string
    {
        return Hash::make($code);
    }

    public function matchesCode(string $code): bool
    {
        return Hash::check($code, $this->code_hash);
    }
}