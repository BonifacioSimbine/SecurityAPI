<?php

namespace App\Http\Controllers;

use App\Http\Resources\AuthResponseResource;
use App\Http\Resources\MessageResource;
use App\Models\AuthAuditLog;
use App\Models\MfaChallenge;
use App\Models\RefreshToken;
use App\Models\Tenant;
use App\Models\User;
use App\Notifications\MfaCodeNotification;
use Illuminate\Auth\Events\Verified;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Str;
use Illuminate\Validation\ValidationException;
use Illuminate\Validation\Rules\Password;
use Laravel\Sanctum\PersonalAccessToken;

class AuthController extends Controller
{
    public function register(Request $request): JsonResponse
    {
        $request->merge([
            'name' => is_string($request->input('name')) ? trim((string) $request->input('name')) : $request->input('name'),
            'email' => is_string($request->input('email')) ? Str::lower(trim((string) $request->input('email'))) : $request->input('email'),
            'device_name' => is_string($request->input('device_name')) ? trim((string) $request->input('device_name')) : $request->input('device_name'),
            'tenant_name' => is_string($request->input('tenant_name')) ? trim((string) $request->input('tenant_name')) : $request->input('tenant_name'),
        ]);

        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|string|email|max:255',
            'password' => ['required', 'string', 'confirmed', Password::min(12)->letters()->mixedCase()->numbers()->symbols()],
            'device_name' => 'nullable|string|max:100',
            'tenant_name' => 'nullable|string|max:100',
        ]);

        $existingUser = User::query()
            ->where('email', $validated['email'])
            ->first();

        if ($existingUser instanceof User) {
            if (! $existingUser->hasVerifiedEmail() && $this->shouldDispatchEmailAction('verification', $existingUser->email)) {
                $existingUser->sendEmailVerificationNotification();
            }

            return $this->registrationAcceptedResponse();
        }

        $user = DB::transaction(function () use ($validated) {
            $tenant = Tenant::create([
                'name' => $validated['tenant_name'] ?? trim($validated['name'])." Workspace",
                'email' => Str::lower(trim($validated['email'])),
            ]);

            $user = User::create([
                'name' => trim($validated['name']),
                'email' => Str::lower(trim($validated['email'])),
                'password' => $validated['password'],
                'tenant_id' => $tenant->id,
            ]);

            $this->logAudit($user, 'register', $request = request(), [
                'tenant_id' => $tenant->id,
            ], $validated['device_name'] ?? null);

            return $user;
        });

        if (config('security.require_verified_email')) {
            $user->sendEmailVerificationNotification();
            $this->markEmailActionDispatched('verification', $user->email);

            return $this->registrationAcceptedResponse();
        }

        $tokens = DB::transaction(fn () => $this->issueTokens($user, $request));

        return $this->authResponse([
            'message' => 'User registered successfully',
            'user' => $tokens['user'],
            'access_token' => $tokens['access_token'],
            'token_type' => 'Bearer',
            'expires_in' => $tokens['expires_in'],
            'refresh_token' => $tokens['refresh_token'],
            'refresh_token_expires_in' => $tokens['refresh_token_expires_in'],
            'abilities' => $tokens['abilities'],
            'device_name' => $tokens['device_name'],
        ], 201);
    }

    public function login(Request $request): JsonResponse
    {
        $credentials = $request->validate([
            'email' => 'required|string|email',
            'password' => 'required|string|max:255',
            'device_name' => 'nullable|string|max:100',
        ]);

        $email = Str::lower(trim($credentials['email']));
        $deviceName = trim((string) ($credentials['device_name'] ?? ''));

        if ($this->isLoginBlacklisted($email, $request)) {
            $this->logAudit(null, 'login_blacklisted', $request, ['email' => $email], $deviceName !== '' ? $deviceName : null);

            return $this->messageResponse('Too many failed login attempts. Try again later.', 423, [
                'blacklisted' => true,
            ]);
        }

        $user = User::query()
            ->where('email', $email)
            ->first();

        if (! $user instanceof User || ! $user->checkPassword($credentials['password'])) {
            $this->recordFailedLogin($email, $request, $user, $deviceName !== '' ? $deviceName : null);

            throw ValidationException::withMessages([
                'email' => ['The provided credentials are incorrect.']
            ]);
        }

        $this->clearFailedLoginAttempts($email, $request);

        if (config('security.require_verified_email') && $user->email_verified_at === null) {
            if ($this->shouldDispatchEmailAction('verification', $user->email)) {
                $user->sendEmailVerificationNotification();
            }

            throw ValidationException::withMessages([
                'email' => ['The provided credentials are incorrect.']
            ]);
        }

        if ($user->mfa_enabled) {
            [$challengeToken, $expiresIn] = $this->createMfaChallenge($user, $request, $deviceName !== '' ? $deviceName : null);

            return $this->messageResponse('MFA verification required.', 202, [
                'mfa_required' => true,
                'challenge_token' => $challengeToken,
                'expires_in' => $expiresIn,
            ]);
        }

        $tokens = DB::transaction(fn () => $this->issueTokens($user, $request));

        $this->logAudit($user, 'login_success', $request, [
            'abilities' => $tokens['abilities'],
        ], $tokens['device_name']);

        return $this->authResponse([
            'message' => 'Login successful',
            'user' => $tokens['user'],
            'access_token' => $tokens['access_token'],
            'token_type' => 'Bearer',
            'expires_in' => $tokens['expires_in'],
            'refresh_token' => $tokens['refresh_token'],
            'refresh_token_expires_in' => $tokens['refresh_token_expires_in'],
            'abilities' => $tokens['abilities'],
            'device_name' => $tokens['device_name'],
        ]);
    }

    public function verifyMfa(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'challenge_token' => 'required|string|max:255',
            'code' => 'required|string|size:6',
        ]);

        $challengeHash = MfaChallenge::hashValue($validated['challenge_token']);
        $tokens = DB::transaction(function () use ($challengeHash, $request) {
            $challenge = MfaChallenge::query()
                ->where('challenge_hash', $challengeHash)
                ->lockForUpdate()
                ->first();

            if (! $challenge instanceof MfaChallenge || $challenge->isExpired() || $challenge->isConsumed()) {
                return $this->messageResponse('MFA challenge is invalid or expired.', 401);
            }

            $contextMismatch = $this->mfaChallengeContextMismatch($challenge, $request);

            if ($contextMismatch !== []) {
                $challenge->forceFill(['consumed_at' => now()])->save();
                $this->clearMfaAttemptCounter($challenge);
                $this->logAudit($challenge->user, 'mfa_context_mismatch', $request, [
                    'checks' => $contextMismatch,
                ], $challenge->device_name);

                return $this->messageResponse('MFA challenge is invalid or expired.', 401);
            }

            $remainingAttempts = $this->remainingMfaAttempts($challenge);

            if ($remainingAttempts < 1) {
                $challenge->forceFill(['consumed_at' => now()])->save();
                $this->clearMfaAttemptCounter($challenge);
                $this->logAudit($challenge->user, 'mfa_locked', $request, [], $challenge->device_name);

                return $this->messageResponse('MFA challenge is invalid or expired.', 401);
            }

            if (! $challenge->matchesCode($request->string('code')->toString())) {
                $remainingAttempts = $this->incrementMfaAttempts($challenge);
                $metadata = ['remaining_attempts' => max($remainingAttempts, 0)];

                if ($remainingAttempts < 1) {
                    $challenge->forceFill(['consumed_at' => now()])->save();
                    $this->clearMfaAttemptCounter($challenge);
                    $this->logAudit($challenge->user, 'mfa_locked', $request, $metadata, $challenge->device_name);

                    return $this->messageResponse('MFA challenge is invalid or expired.', 401);
                }

                $this->logAudit($challenge->user, 'mfa_failed', $request, $metadata, $challenge->device_name);

                return $this->messageResponse('Invalid MFA code.', 422, [
                    'remaining_attempts' => $remainingAttempts,
                ]);
            }

            $user = $challenge->user;

            if (! $user instanceof User) {
                return $this->messageResponse('MFA challenge is invalid or expired.', 401);
            }

            $challenge->forceFill([
                'verified_at' => now(),
                'consumed_at' => now(),
            ])->save();

            $this->clearMfaAttemptCounter($challenge);

            $request->merge(['device_name' => $challenge->device_name]);

            return $this->issueTokens($user, $request);
        });

        if ($tokens instanceof JsonResponse) {
            return $tokens;
        }

        $user = $tokens['user'];

        $this->logAudit($user, 'mfa_verified', $request, [
            'abilities' => $tokens['abilities'],
        ], $tokens['device_name']);

        return $this->authResponse([
            'message' => 'MFA verified successfully.',
            'user' => $tokens['user'],
            'access_token' => $tokens['access_token'],
            'token_type' => 'Bearer',
            'expires_in' => $tokens['expires_in'],
            'refresh_token' => $tokens['refresh_token'],
            'refresh_token_expires_in' => $tokens['refresh_token_expires_in'],
            'abilities' => $tokens['abilities'],
            'device_name' => $tokens['device_name'],
        ]);
    }

    public function enableMfa(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return $this->messageResponse('User not authenticated', 401);
        }

        $validated = $request->validate([
            'password' => 'required|string|max:255',
        ]);

        if (! $user->checkPassword($validated['password'])) {
            return $this->messageResponse('Current password is incorrect.', 422);
        }

        $user->forceFill(['mfa_enabled' => true])->save();
        $this->logAudit($user, 'mfa_enabled', $request);

        return $this->messageResponse('MFA enabled successfully.', 200, ['user' => $user->fresh()]);
    }

    public function disableMfa(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return $this->messageResponse('User not authenticated', 401);
        }

        $validated = $request->validate([
            'password' => 'required|string|max:255',
        ]);

        if (! $user->checkPassword($validated['password'])) {
            return $this->messageResponse('Current password is incorrect.', 422);
        }

        $user->forceFill(['mfa_enabled' => false])->save();
        $user->mfaChallenges()->delete();
        $this->logAudit($user, 'mfa_disabled', $request);

        return $this->messageResponse('MFA disabled successfully.', 200, ['user' => $user->fresh()]);
    }

    public function refresh(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'refresh_token' => 'required|string|max:255',
        ]);

        $refreshTokenHash = RefreshToken::hashToken($validated['refresh_token']);

        $tokens = DB::transaction(function () use ($refreshTokenHash, $request) {
            $storedToken = RefreshToken::query()
                ->where('token_hash', $refreshTokenHash)
                ->lockForUpdate()
                ->first();

            if (! $storedToken instanceof RefreshToken || $storedToken->isRevoked() || $storedToken->isExpired()) {
                return $this->messageResponse('Refresh token is invalid or expired.', 401);
            }

            $user = $storedToken->user;

            if (! $user instanceof User) {
                return $this->messageResponse('Refresh token is invalid or expired.', 401);
            }

            /** @var PersonalAccessToken|null $linkedAccessToken */
            $linkedAccessToken = $storedToken->accessToken;

            if (! $linkedAccessToken instanceof PersonalAccessToken || ! $linkedAccessToken->can('token:refresh')) {
                return $this->messageResponse('This token cannot be refreshed.', 403);
            }

            $contextMismatch = $this->refreshTokenContextMismatch($storedToken, $request);

            if ($contextMismatch !== []) {
                if ((bool) config('security.refresh_token_revoke_on_context_mismatch')) {
                    $storedToken->forceFill([
                        'revoked_at' => now(),
                        'last_used_at' => now(),
                    ])->save();

                    $linkedAccessToken?->delete();
                }

                $this->logAudit($user, 'refresh_context_mismatch', $request, [
                    'checks' => $contextMismatch,
                ], $storedToken->device_name);

                return $this->messageResponse('Refresh token is invalid or expired.', 401);
            }

            $storedToken->forceFill([
                'revoked_at' => now(),
                'last_used_at' => now(),
            ])->save();

            if ($storedToken->access_token_id !== null) {
                 /** @var PersonalAccessToken|null $linkedAccessToken */
                 $linkedAccessToken = $storedToken->accessToken;

                 $linkedAccessToken?->delete();
            }

            $request->merge([
                'device_name' => $storedToken->device_name,
            ]);

            return $this->issueTokens($user, $request);
        });

        if ($tokens instanceof JsonResponse) {
            return $tokens;
        }

        return $this->authResponse([
            'message' => 'Token refreshed successfully',
            'user' => $tokens['user'],
            'access_token' => $tokens['access_token'],
            'token_type' => 'Bearer',
            'expires_in' => $tokens['expires_in'],
            'refresh_token' => $tokens['refresh_token'],
            'refresh_token_expires_in' => $tokens['refresh_token_expires_in'],
            'abilities' => $tokens['abilities'],
            'device_name' => $tokens['device_name'],
        ]);
    }

    public function verifyEmail(Request $request, string $id, string $hash): JsonResponse
    {
        $user = User::query()->find($id);

        if (! $user instanceof User) {
            return $this->messageResponse('Invalid verification link.', 404);
        }

        if (! hash_equals(sha1($user->getEmailForVerification()), $hash)) {
            return $this->messageResponse('Invalid verification link.', 403);
        }

        if (! $user->hasVerifiedEmail()) {
            $user->markEmailAsVerified();
            event(new Verified($user));
        }

        return $this->messageResponse('Email verified successfully.');
    }

    public function resendVerificationEmail(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email' => 'required|string|email|max:255',
        ]);

        $user = User::query()
            ->where('email', Str::lower(trim($validated['email'])))
            ->first();

        if ($user instanceof User && ! $user->hasVerifiedEmail() && $this->shouldDispatchEmailAction('verification', $user->email)) {
            $user->sendEmailVerificationNotification();
        }

        return $this->messageResponse('If the account exists and is not verified, a new verification email has been sent.');
    }

    public function logout(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return $this->messageResponse('User not authenticated', 401);
        }

        $validated = $request->validate([
            'all_devices' => 'sometimes|boolean',
        ]);

        $allDevices = (bool) ($validated['all_devices'] ?? false);
        /** @var PersonalAccessToken|null $currentToken */
        $currentToken = $user->currentAccessToken();

        if ($allDevices && ! $user->tokenCan('auth:logout:all')) {
            return $this->messageResponse('This token cannot logout all devices.', 403);
        }

        DB::transaction(function () use ($user, $currentToken, $allDevices): void {
            if ($allDevices || $currentToken === null) {
                $user->revokeAccessTokens();
                $user->revokeRefreshTokens();

                return;
            }

            $user->revokeRefreshTokensForAccessToken($currentToken->id);
            $currentToken->delete();
        });

        $this->logAudit($user, $allDevices ? 'logout_all_devices' : 'logout_current_device', $request, [], $currentToken?->name);

        Auth::forgetGuards();
        $request->setUserResolver(static fn () => null);

        return $this->messageResponse($allDevices ? 'Logout successful on all devices.' : 'Logout successful on the current device.');
    }

    public function me(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return $this->messageResponse('User not authenticated', 401);
        }

        return $this->messageResponse('Authenticated user retrieved successfully.', 200, ['user' => $user]);
    }

    private function issueTokens(User $user, Request $request): array
    {
        $user->pruneExpiredRefreshTokens();

        $deviceName = $user->defaultDeviceName($request->input('device_name'), $request->userAgent());
        $abilities = $user->defaultTokenAbilities();

        $accessToken = $user->generateAccessToken(
            $deviceName,
            $abilities,
            now()->addMinutes((int) config('security.access_token_ttl_minutes'))
        );

        $plainRefreshToken = Str::random(96);

        $user->refreshTokens()->create([
            'access_token_id' => $accessToken->accessToken->id,
            'device_name' => $deviceName,
            'token_hash' => RefreshToken::hashToken($plainRefreshToken),
            'ip_address' => $request->ip(),
            'user_agent' => Str::limit((string) $request->userAgent(), 255, ''),
            'expires_at' => now()->addDays((int) config('security.refresh_token_ttl_days')),
        ]);

        $user->pruneExcessAccessTokens((int) config('security.max_active_access_tokens'));
        $user->pruneExcessRefreshTokens((int) config('security.max_active_refresh_tokens'));

        return [
            'user' => $user->fresh(),
            'access_token' => $accessToken->plainTextToken,
            'expires_in' => (int) config('security.access_token_ttl_minutes') * 60,
            'refresh_token' => $plainRefreshToken,
            'refresh_token_expires_in' => (int) config('security.refresh_token_ttl_days') * 86400,
            'abilities' => $abilities,
            'device_name' => $deviceName,
        ];
    }

    private function loginAttemptsKey(string $email, Request $request): string
    {
        return 'auth:login:attempts:'.sha1($email.'|'.$request->ip());
    }

    private function loginBlacklistKey(string $email, Request $request): string
    {
        return 'auth:login:blacklist:'.sha1($email.'|'.$request->ip());
    }

    private function mfaAttemptsKey(MfaChallenge $challenge): string
    {
        return 'auth:mfa:attempts:'.$challenge->challenge_hash;
    }

    private function auditDeduplicationKey(?User $user, string $event, Request $request, array $metadata = [], ?string $deviceName = null): string
    {
        return 'auth:audit:'.sha1(json_encode([
            'event' => $event,
            'user_id' => $user?->id,
            'tenant_id' => $user?->tenant_id,
            'email' => $metadata['email'] ?? null,
            'ip_address' => $request->ip(),
            'device_name' => $deviceName,
        ], JSON_THROW_ON_ERROR));
    }

    private function emailActionCooldownKey(string $action, string $email): string
    {
        return 'auth:email:'.$action.':'.sha1($email);
    }

    private function normalizedUserAgent(?string $userAgent): ?string
    {
        if (! is_string($userAgent)) {
            return null;
        }

        $normalized = trim($userAgent);

        if ($normalized === '') {
            return null;
        }

        return Str::limit($normalized, 255, '');
    }

    private function isLoginBlacklisted(string $email, Request $request): bool
    {
        return Cache::has($this->loginBlacklistKey($email, $request));
    }

    private function remainingMfaAttempts(MfaChallenge $challenge): int
    {
        $attempts = (int) Cache::get($this->mfaAttemptsKey($challenge), 0);

        return max((int) config('security.mfa_max_attempts') - $attempts, 0);
    }

    private function incrementMfaAttempts(MfaChallenge $challenge): int
    {
        $key = $this->mfaAttemptsKey($challenge);
        $attempts = (int) Cache::get($key, 0) + 1;
        $ttl = max(now()->diffInSeconds($challenge->expires_at, false), 60);

        Cache::put($key, $attempts, now()->addSeconds($ttl));

        return max((int) config('security.mfa_max_attempts') - $attempts, 0);
    }

    private function clearMfaAttemptCounter(MfaChallenge $challenge): void
    {
        Cache::forget($this->mfaAttemptsKey($challenge));
    }

    private function shouldSkipAuditLog(?User $user, string $event, Request $request, array $metadata = [], ?string $deviceName = null): bool
    {
        $deduplicatedEvents = (array) config('security.audit_log_deduplicated_events', []);

        if (! in_array($event, $deduplicatedEvents, true)) {
            return false;
        }

        $ttlSeconds = max((int) config('security.audit_log_deduplication_seconds', 0), 0);

        if ($ttlSeconds < 1) {
            return false;
        }

        return ! Cache::add($this->auditDeduplicationKey($user, $event, $request, $metadata, $deviceName), true, now()->addSeconds($ttlSeconds));
    }

    private function shouldDispatchEmailAction(string $action, string $email): bool
    {
        $ttlSeconds = match ($action) {
            'verification' => (int) config('security.verification_email_cooldown_seconds'),
            default => 0,
        };

        if ($ttlSeconds < 1) {
            return true;
        }

        return Cache::add($this->emailActionCooldownKey($action, $email), true, now()->addSeconds($ttlSeconds));
    }

    private function markEmailActionDispatched(string $action, string $email): void
    {
        $ttlSeconds = match ($action) {
            'verification' => (int) config('security.verification_email_cooldown_seconds'),
            default => 0,
        };

        if ($ttlSeconds > 0) {
            Cache::put($this->emailActionCooldownKey($action, $email), true, now()->addSeconds($ttlSeconds));
        }
    }

    private function refreshTokenContextMismatch(RefreshToken $storedToken, Request $request): array
    {
        $mismatches = [];

        if ((bool) config('security.refresh_token_require_same_ip')) {
            $storedIp = $storedToken->ip_address;
            $requestIp = $request->ip();

            if (is_string($storedIp) && $storedIp !== '' && is_string($requestIp) && $requestIp !== '' && ! hash_equals($storedIp, $requestIp)) {
                $mismatches[] = 'ip';
            }
        }

        if ((bool) config('security.refresh_token_require_same_user_agent')) {
            $storedUserAgent = $this->normalizedUserAgent($storedToken->user_agent);
            $requestUserAgent = $this->normalizedUserAgent($request->userAgent());

            if ($storedUserAgent !== null && $requestUserAgent !== null && ! hash_equals($storedUserAgent, $requestUserAgent)) {
                $mismatches[] = 'user_agent';
            }
        }

        return $mismatches;
    }

    private function mfaChallengeContextMismatch(MfaChallenge $challenge, Request $request): array
    {
        $mismatches = [];

        if ((bool) config('security.mfa_challenge_require_same_ip')) {
            $storedIp = $challenge->ip_address;
            $requestIp = $request->ip();

            if (is_string($storedIp) && $storedIp !== '' && is_string($requestIp) && $requestIp !== '' && ! hash_equals($storedIp, $requestIp)) {
                $mismatches[] = 'ip';
            }
        }

        if ((bool) config('security.mfa_challenge_require_same_user_agent')) {
            $storedUserAgent = $this->normalizedUserAgent($challenge->user_agent);
            $requestUserAgent = $this->normalizedUserAgent($request->userAgent());

            if ($storedUserAgent !== null && $requestUserAgent !== null && ! hash_equals($storedUserAgent, $requestUserAgent)) {
                $mismatches[] = 'user_agent';
            }
        }

        return $mismatches;
    }

    private function recordFailedLogin(string $email, Request $request, ?User $user = null, ?string $deviceName = null): void
    {
        $attemptsKey = $this->loginAttemptsKey($email, $request);
        $blacklistKey = $this->loginBlacklistKey($email, $request);
        $attempts = (int) Cache::get($attemptsKey, 0) + 1;

        Cache::put($attemptsKey, $attempts, now()->addMinutes((int) config('security.login_blacklist_minutes')));

        if ($attempts >= (int) config('security.login_blacklist_threshold')) {
            Cache::put($blacklistKey, true, now()->addMinutes((int) config('security.login_blacklist_minutes')));
        }

        $this->logAudit($user, 'login_failed', $request, [
            'email' => $email,
            'attempts' => $attempts,
        ], $deviceName);
    }

    private function clearFailedLoginAttempts(string $email, Request $request): void
    {
        Cache::forget($this->loginAttemptsKey($email, $request));
        Cache::forget($this->loginBlacklistKey($email, $request));
    }

    private function createMfaChallenge(User $user, Request $request, ?string $deviceName = null): array
    {
        $plainChallengeToken = Str::random(96);
        $code = (string) random_int(100000, 999999);
        $resolvedDeviceName = $user->defaultDeviceName($deviceName, $request->userAgent());
        $expiresInMinutes = (int) config('security.mfa_code_ttl_minutes');

        $user->mfaChallenges()->create([
            'challenge_hash' => MfaChallenge::hashValue($plainChallengeToken),
            'code_hash' => MfaChallenge::hashCode($code),
            'device_name' => $resolvedDeviceName,
            'ip_address' => $request->ip(),
            'user_agent' => Str::limit((string) $request->userAgent(), 255, ''),
            'expires_at' => now()->addMinutes($expiresInMinutes),
        ]);

        $user->notify(new MfaCodeNotification($code, $expiresInMinutes, $resolvedDeviceName));
        $this->logAudit($user, 'mfa_challenge_created', $request, [], $resolvedDeviceName);

        return [$plainChallengeToken, $expiresInMinutes * 60];
    }

    private function logAudit(?User $user, string $event, Request $request, array $metadata = [], ?string $deviceName = null): void
    {
        if ($this->shouldSkipAuditLog($user, $event, $request, $metadata, $deviceName)) {
            return;
        }

        AuthAuditLog::query()->create([
            'tenant_id' => $user?->tenant_id,
            'user_id' => $user?->id,
            'event' => $event,
            'device_name' => $deviceName,
            'ip_address' => $request->ip(),
            'user_agent' => Str::limit((string) $request->userAgent(), 255, ''),
            'metadata' => $metadata,
            'occurred_at' => now(),
        ]);
    }

    private function authResponse(array $payload, int $status = 200): JsonResponse
    {
        return $this->preventSensitiveCaching(
            (new AuthResponseResource($payload))->response()->setStatusCode($status)
        );
    }

    private function messageResponse(string $message, int $status = 200, array $data = []): JsonResponse
    {
        $response = (new MessageResource(array_merge(['message' => $message], $data)))
            ->response()
            ->setStatusCode($status);

        if (array_intersect(array_keys($data), ['access_token', 'refresh_token', 'challenge_token']) !== []) {
            return $this->preventSensitiveCaching($response);
        }

        return $response;
    }

    private function registrationAcceptedResponse(): JsonResponse
    {
        return $this->messageResponse(
            'If the email is eligible, account setup instructions have been sent.',
            202,
            [
                'verification_required' => true,
            ]
        );
    }

    private function preventSensitiveCaching(JsonResponse $response): JsonResponse
    {
        $response->headers->set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
        $response->headers->set('Pragma', 'no-cache');
        $response->headers->set('Expires', '0');

        return $response;
    }
}
