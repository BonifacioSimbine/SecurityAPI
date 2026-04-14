<?php

namespace App\Models;

use Illuminate\Auth\MustVerifyEmail;
use Illuminate\Contracts\Auth\MustVerifyEmail as MustVerifyEmailContract;
use Illuminate\Database\Eloquent\Factories\HasFactory;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Notifications\Notifiable;
use Illuminate\Support\Facades\Hash;
use App\Enums\Role;
use Illuminate\Support\Str;
use DateTimeInterface;
use Laravel\Sanctum\HasApiTokens;
use Laravel\Sanctum\NewAccessToken;
use Laravel\Sanctum\PersonalAccessToken;


class User extends Authenticatable implements MustVerifyEmailContract
{
    use HasApiTokens, HasFactory, MustVerifyEmail, Notifiable;

    protected $fillable = [
        'name',
        'email',
        'password',
        'tenant_id',
        'mfa_enabled',
    ];

    protected $hidden = [
        'password',
        'remember_token'
    ];

    protected $casts = [
        'email_verified_at' => 'datetime',
        'password' => 'hashed',
        'role' => Role::class,
        'mfa_enabled' => 'boolean',
    ];

    public function tenant(): BelongsTo
    {
        return $this->belongsTo(Tenant::class);
    }

    public function refreshTokens(): HasMany
    {
        return $this->hasMany(RefreshToken::class);
    }

    public function authAuditLogs(): HasMany
    {
        return $this->hasMany(AuthAuditLog::class);
    }

    public function mfaChallenges(): HasMany
    {
        return $this->hasMany(MfaChallenge::class);
    }

    public function generateAccessToken(string $tokenName = 'access_token', array $abilities = ['access'], ?DateTimeInterface $expiresAt = null): NewAccessToken
    {
        return $this->createToken($tokenName, $abilities, $expiresAt);
    }

    public function revokeAccessTokens(): void
    {
        $this->tokens()->delete();
    }

    public function revokeRefreshTokens(): void
    {
        $this->refreshTokens()
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);
    }

    public function revokeRefreshTokensForAccessToken(int $accessTokenId): void
    {
        $this->refreshTokens()
            ->where('access_token_id', $accessTokenId)
            ->whereNull('revoked_at')
            ->update(['revoked_at' => now()]);
    }

    public function pruneExpiredRefreshTokens(): void
    {
        $this->refreshTokens()
            ->where(function ($query): void {
                $query->whereNotNull('revoked_at')
                    ->orWhere('expires_at', '<=', now());
            })
            ->delete();
    }

    public function pruneExcessAccessTokens(int $keep): void
    {
        if ($keep < 1) {
            $this->revokeAccessTokens();

            return;
        }

        $tokenIds = $this->tokens()
            ->orderByRaw('COALESCE(last_used_at, created_at) desc')
            ->pluck('id')
            ->slice($keep)
            ->values();

        if ($tokenIds->isNotEmpty()) {
            PersonalAccessToken::query()->whereIn('id', $tokenIds)->delete();
        }
    }

    public function pruneExcessRefreshTokens(int $keep): void
    {
        if ($keep < 1) {
            $this->refreshTokens()->delete();

            return;
        }

        $refreshTokenIds = $this->refreshTokens()
            ->orderByRaw('COALESCE(last_used_at, created_at) desc')
            ->pluck('id')
            ->slice($keep)
            ->values();

        if ($refreshTokenIds->isNotEmpty()) {
            $this->refreshTokens()->whereIn('id', $refreshTokenIds)->delete();
        }
    }

    public function checkPassword($password)
    {
        return Hash::check($password, $this->password);
    }

    public function defaultTokenAbilities(): array
    {
        $abilities = [
            'profile:read',
            'dashboard:read',
            'users:self:read',
            'users:tenant:read',
            'token:refresh',
            'auth:logout:self',
            'mfa:manage',
        ];

        if ($this->isAdmin()) {
            $abilities[] = 'auth:logout:all';
            $abilities[] = 'admin:dashboard:read';
            $abilities[] = 'admin:users:read';
            $abilities[] = 'users:all:read';
            $abilities[] = 'audit:read';
        }

        return array_values(array_unique($abilities));
    }

    public function defaultDeviceName(?string $deviceName = null, ?string $userAgent = null): string
    {
        if (is_string($deviceName) && trim($deviceName) !== '') {
            return Str::limit(trim($deviceName), 100, '');
        }

        if (is_string($userAgent) && trim($userAgent) !== '') {
            return Str::limit(trim($userAgent), 100, '');
        }

        return 'unknown-device';
    }

    public function isAdmin()
    {
        return $this->role === Role::ADMIN;
    }

    public function isUser()
    {
        return $this->role === Role::USER;
    }

    public function sharesTenantWith(User $otherUser): bool
    {
        return $this->tenant_id !== null && $this->tenant_id === $otherUser->tenant_id;
    }
}
