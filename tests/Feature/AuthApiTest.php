<?php

namespace Tests\Feature;

use App\Models\AuthAuditLog;
use App\Models\MfaChallenge;
use App\Enums\Role;
use App\Models\RefreshToken;
use App\Models\User;
use App\Notifications\MfaCodeNotification;
use Illuminate\Auth\Passwords\PasswordBroker;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Auth\Notifications\VerifyEmail;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Notification;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Facades\URL;
use Laravel\Sanctum\Sanctum;
use Tests\TestCase;

class AuthApiTest extends TestCase
{
    use RefreshDatabase;

    public function test_register_ignores_role_injection_and_returns_generic_verification_response(): void
    {
        Notification::fake();

        $response = $this->postJson('/api/register', [
            'name' => 'Secure User',
            'email' => 'secure@example.com',
            'password' => 'StrongPass!123!',
            'password_confirmation' => 'StrongPass!123!',
            'role' => 'admin',
        ]);

        $response->assertStatus(202)
            ->assertJsonPath('message', 'If the email is eligible, account setup instructions have been sent.')
            ->assertJsonPath('verification_required', true)
            ->assertJsonMissingPath('user')
            ->assertJsonMissingPath('access_token')
            ->assertJsonMissingPath('refresh_token');

        $this->assertDatabaseHas('users', [
            'email' => 'secure@example.com',
            'role' => Role::USER->value,
        ]);

        Notification::assertSentTo(User::query()->first(), VerifyEmail::class);
    }

    public function test_login_is_rate_limited_after_repeated_failures(): void
    {
        User::factory()->create([
            'email' => 'limit@example.com',
            'password' => 'StrongPass!123!',
        ]);

        foreach (range(1, 5) as $attempt) {
            $this->postJson('/api/login', [
                'email' => 'limit@example.com',
                'password' => 'wrong-password',
            ])->assertStatus(422);
        }

        $this->postJson('/api/login', [
            'email' => 'limit@example.com',
            'password' => 'wrong-password',
        ])->assertStatus(429);
    }

    public function test_refresh_rotates_refresh_token(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $login = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ])->assertOk();

        $refreshToken = $login->json('refresh_token');

        $refreshResponse = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/refresh', [
            'refresh_token' => $refreshToken,
        ]);

        $refreshResponse->assertOk()
            ->assertJsonStructure(['access_token', 'refresh_token']);

        $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/refresh', [
            'refresh_token' => $refreshToken,
        ])->assertStatus(401);
    }

    public function test_refresh_rejects_user_agent_mismatch_and_revokes_token(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $login = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/login', [
                'email' => $user->email,
                'password' => 'StrongPass!123!',
            ])->assertOk();

        $refreshToken = $login->json('refresh_token');

        $this->withHeaders(['User-Agent' => 'Browser B'])
            ->postJson('/api/refresh', [
                'refresh_token' => $refreshToken,
            ])->assertStatus(401);

        $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/refresh', [
                'refresh_token' => $refreshToken,
            ])->assertStatus(401);
    }

    public function test_refresh_can_enforce_ip_match_when_enabled(): void
    {
        config()->set('security.refresh_token_require_same_ip', true);

        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $login = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->withServerVariables(['REMOTE_ADDR' => '10.0.0.10'])
            ->postJson('/api/login', [
                'email' => $user->email,
                'password' => 'StrongPass!123!',
            ])->assertOk();

        $refreshToken = $login->json('refresh_token');

        $this->withHeaders(['User-Agent' => 'Browser A'])
            ->withServerVariables(['REMOTE_ADDR' => '10.0.0.11'])
            ->postJson('/api/refresh', [
                'refresh_token' => $refreshToken,
            ])->assertStatus(401);
    }

    public function test_logout_revokes_access_and_refresh_tokens(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $login = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
            'device_name' => 'iphone',
        ])->assertOk();

        $accessToken = $login->json('access_token');

        $this->withHeader('Authorization', 'Bearer '.$accessToken)
            ->postJson('/api/logout')
            ->assertOk();

        $this->withHeader('Authorization', 'Bearer '.$accessToken)
            ->getJson('/api/me')
            ->assertStatus(401);

        $this->assertDatabaseCount('refresh_tokens', 0);
    }

    public function test_user_must_verify_email_before_login(): void
    {
        Notification::fake();

        $user = User::factory()->unverified()->create([
            'password' => 'StrongPass!123!',
        ]);

        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ])->assertStatus(422)
            ->assertJsonValidationErrors('email');

        Notification::assertSentTo($user, VerifyEmail::class);

        $verificationUrl = URL::temporarySignedRoute(
            'verification.verify',
            now()->addMinutes(config('auth.verification.expire')),
            ['id' => $user->id, 'hash' => sha1($user->getEmailForVerification())]
        );

        $this->getJson($verificationUrl)
            ->assertOk()
            ->assertJsonPath('message', 'Email verified successfully.');

        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ])->assertOk();
    }

    public function test_can_send_and_complete_password_reset(): void
    {
        Notification::fake();

        /** @var User $user */
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $this->postJson('/api/forgot-password', [
            'email' => $user->email,
        ])->assertOk();

        Notification::assertSentTo($user, ResetPassword::class);

        /** @var PasswordBroker $passwordBroker */
        $passwordBroker = Password::broker();
        $token = $passwordBroker->createToken($user);

        $this->postJson('/api/reset-password', [
            'email' => $user->email,
            'token' => $token,
            'password' => 'EvenStronger!456',
            'password_confirmation' => 'EvenStronger!456',
        ])->assertOk();

        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'EvenStronger!456',
        ])->assertOk();

        Notification::assertSentTo($user, ResetPassword::class, function (ResetPassword $notification) use ($user): bool {
            $url = $notification->toMail($user)->actionUrl;

            $this->assertStringContainsString('/reset-password#token=', $url);
            $this->assertStringNotContainsString('/reset-password?token=', $url);
            $this->assertStringContainsString('&email=', $url);

            return true;
        });
    }

    public function test_password_reset_failure_does_not_expose_broker_status(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $this->postJson('/api/reset-password', [
            'email' => $user->email,
            'token' => 'invalid-token',
            'password' => 'EvenStronger!456',
            'password_confirmation' => 'EvenStronger!456',
        ])->assertStatus(422)
            ->assertJsonPath('message', 'Password reset could not be completed.')
            ->assertJsonMissingPath('status');
    }

    public function test_logout_can_be_limited_to_current_device(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'role' => Role::ADMIN,
        ]);

        $firstLogin = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
            'device_name' => 'laptop',
        ])->assertOk();

        $secondLogin = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
            'device_name' => 'tablet',
        ])->assertOk();

        $this->withHeader('Authorization', 'Bearer '.$firstLogin->json('access_token'))
            ->postJson('/api/logout', ['all_devices' => false])
            ->assertOk()
            ->assertJsonPath('message', 'Logout successful on the current device.');

        $this->withHeader('Authorization', 'Bearer '.$firstLogin->json('access_token'))
            ->getJson('/api/me')
            ->assertStatus(401);

        $this->withHeader('Authorization', 'Bearer '.$secondLogin->json('access_token'))
            ->getJson('/api/me')
            ->assertOk();
    }

    public function test_authenticated_user_can_access_secure_dashboard(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        AuthAuditLog::query()->create([
            'tenant_id' => $user->tenant_id,
            'user_id' => $user->id,
            'event' => 'login_success',
            'device_name' => 'browser',
            'ip_address' => '127.0.0.1',
            'user_agent' => 'PHPUnit',
            'metadata' => [],
            'occurred_at' => now(),
        ]);

        Sanctum::actingAs($user, ['dashboard:read']);

        $this->getJson('/api/dashboard')
            ->assertOk()
            ->assertJsonPath('message', 'Dashboard retrieved successfully.')
            ->assertJsonPath('dashboard.user.id', $user->id)
            ->assertJsonPath('dashboard.user.mfa_enabled', true)
            ->assertJsonPath('dashboard.user.has_verified_email', true)
            ->assertJsonPath('dashboard.tenant.id', $user->tenant_id)
            ->assertJsonFragment(['event' => 'login_success']);
    }

    public function test_dashboard_requires_authentication(): void
    {
        $this->getJson('/api/dashboard')->assertStatus(401);
    }

    public function test_admin_dashboard_requires_admin_role_and_ability(): void
    {
        $admin = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);
        User::query()->whereKey($admin->id)->update(['role' => Role::ADMIN->value]);
        $admin->refresh();

        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'tenant_id' => $admin->tenant_id,
        ]);

        AuthAuditLog::query()->create([
            'tenant_id' => $admin->tenant_id,
            'user_id' => $admin->id,
            'event' => 'login_success',
            'device_name' => 'browser',
            'ip_address' => '127.0.0.1',
            'user_agent' => 'PHPUnit',
            'metadata' => [],
            'occurred_at' => now(),
        ]);

        Sanctum::actingAs($user, ['admin:dashboard:read']);
        $this->getJson('/api/admin/dashboard')->assertStatus(403);

        Sanctum::actingAs($admin, ['admin:dashboard:read']);
        $this->getJson('/api/admin/dashboard')
            ->assertOk()
            ->assertJsonPath('message', 'Admin dashboard retrieved successfully.')
            ->assertJsonPath('dashboard.tenant.id', $admin->tenant_id)
            ->assertJsonPath('dashboard.tenant.users_count', 2)
            ->assertJsonPath('dashboard.tenant.admins_count', 1)
            ->assertJsonPath('dashboard.security.audit_events_count', 1)
            ->assertJsonFragment(['event' => 'login_success']);
    }

    public function test_role_and_policy_protected_endpoints_enforce_access(): void
    {
        $admin = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);
        User::query()->whereKey($admin->id)->update(['role' => Role::ADMIN->value]);
        $admin->refresh();
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'tenant_id' => $admin->tenant_id,
        ]);
        $otherUser = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        Sanctum::actingAs($user, ['users:self:read']);
        $this->getJson('/api/admin/users')
            ->assertStatus(403);

        Sanctum::actingAs($admin, ['users:all:read', 'admin:users:read']);
        $this->getJson('/api/admin/users')
            ->assertOk()
            ->assertJsonStructure(['message', 'data', 'meta', 'links'])
            ->assertJsonPath('links.first', 'api/admin/users?page=1')
            ->assertJsonMissingPath('data.0.tenant_id')
            ->assertJsonMissingPath('data.0.mfa_enabled')
            ->assertJsonMissingPath('data.0.has_verified_email')
            ->assertJsonMissingPath('data.0.email_verified_at');

        Sanctum::actingAs($user, ['users:self:read']);
        $this->getJson('/api/users/'.$user->id)
            ->assertOk();

        Sanctum::actingAs($admin, ['users:all:read', 'users:tenant:read']);
        $this->getJson('/api/users/'.$user->id)
            ->assertOk()
            ->assertJsonMissingPath('user.tenant_id')
            ->assertJsonMissingPath('user.mfa_enabled')
            ->assertJsonMissingPath('user.has_verified_email')
            ->assertJsonMissingPath('user.email_verified_at');

        Sanctum::actingAs($user, ['users:self:read']);
        $this->getJson('/api/users/'.$otherUser->id)
            ->assertStatus(403);
    }

    public function test_login_blacklist_temporarily_blocks_after_threshold(): void
    {
        config()->set('security.login_blacklist_threshold', 3);
        config()->set('security.login_blacklist_minutes', 1);
        config()->set('security.login_rate_limit_per_minute', 100);
        config()->set('security.login_ip_rate_limit_per_minute', 100);

        $user = User::factory()->create([
            'email' => 'blacklist@example.com',
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        foreach (range(1, 3) as $attempt) {
            $this->postJson('/api/login', [
                'email' => $user->email,
                'password' => 'wrong-password',
            ])->assertStatus(422);
        }

        $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ])->assertStatus(423)
            ->assertJsonPath('blacklisted', true);
    }

    public function test_mfa_enabled_user_must_verify_code_before_getting_tokens(): void
    {
        Notification::fake();

        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        $login = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
            'device_name' => 'macbook',
        ])->assertStatus(202)
            ->assertJsonPath('mfa_required', true);

        $challengeToken = $login->json('challenge_token');

        $notification = null;
        Notification::assertSentTo($user, MfaCodeNotification::class, function (MfaCodeNotification $sentNotification) use (&$notification) {
            $notification = $sentNotification;

            return true;
        });

        $this->assertInstanceOf(MfaCodeNotification::class, $notification);
        /** @var MfaCodeNotification $notification */

        $challenge = MfaChallenge::query()->latest()->first();

        $this->assertInstanceOf(MfaChallenge::class, $challenge);
        $this->assertNotSame(hash('sha256', $notification->code), $challenge->code_hash);
        $this->assertTrue(Hash::check($notification->code, $challenge->code_hash));

        $response = $this->postJson('/api/mfa/verify', [
            'challenge_token' => $challengeToken,
            'code' => $notification->code,
        ]);

        $response->assertOk()
            ->assertJsonStructure(['access_token', 'refresh_token', 'abilities']);

        $cacheControl = (string) $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('no-cache', $cacheControl);
        $this->assertStringContainsString('must-revalidate', $cacheControl);
        $this->assertStringContainsString('private', $cacheControl);

        $this->assertDatabaseHas('mfa_challenges', [
            'user_id' => $user->id,
        ]);
        $this->assertNotNull(MfaChallenge::query()->latest()->first()?->consumed_at);
    }

    public function test_mfa_challenge_is_locked_after_max_failed_attempts(): void
    {
        Notification::fake();

        config()->set('security.mfa_max_attempts', 2);
        config()->set('security.mfa_rate_limit_per_minute', 100);

        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        $login = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ])->assertStatus(202);

        $challengeToken = $login->json('challenge_token');

        $this->postJson('/api/mfa/verify', [
            'challenge_token' => $challengeToken,
            'code' => '000000',
        ])->assertStatus(422)
            ->assertJsonPath('remaining_attempts', 1);

        $this->postJson('/api/mfa/verify', [
            'challenge_token' => $challengeToken,
            'code' => '000000',
        ])->assertStatus(401);

        $this->postJson('/api/mfa/verify', [
            'challenge_token' => $challengeToken,
            'code' => '000000',
        ])->assertStatus(401);
    }

    public function test_mfa_verification_rejects_user_agent_mismatch_and_consumes_challenge(): void
    {
        Notification::fake();

        /** @var User $user */
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        $login = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/login', [
                'email' => $user->email,
                'password' => 'StrongPass!123!',
            ])->assertStatus(202);

        $challengeToken = $login->json('challenge_token');

        $notification = null;
        Notification::assertSentTo($user, MfaCodeNotification::class, function (MfaCodeNotification $sentNotification) use (&$notification) {
            $notification = $sentNotification;

            return true;
        });

        $this->assertInstanceOf(MfaCodeNotification::class, $notification);
        /** @var MfaCodeNotification $notification */

        $this->withHeaders(['User-Agent' => 'Browser B'])
            ->postJson('/api/mfa/verify', [
                'challenge_token' => $challengeToken,
                'code' => $notification->code,
            ])->assertStatus(401);

        $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/mfa/verify', [
                'challenge_token' => $challengeToken,
                'code' => $notification->code,
            ])->assertStatus(401);
    }

    public function test_password_reset_invalidates_outstanding_mfa_challenges(): void
    {
        Notification::fake();

        /** @var User $user */
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        $login = $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/login', [
                'email' => $user->email,
                'password' => 'StrongPass!123!',
            ])->assertStatus(202);

        $challengeToken = $login->json('challenge_token');

        $notification = null;
        Notification::assertSentTo($user, MfaCodeNotification::class, function (MfaCodeNotification $sentNotification) use (&$notification) {
            $notification = $sentNotification;

            return true;
        });

        $this->assertInstanceOf(MfaCodeNotification::class, $notification);
        /** @var MfaCodeNotification $notification */

        /** @var PasswordBroker $passwordBroker */
        $passwordBroker = Password::broker();
        $token = $passwordBroker->createToken($user);

        $this->postJson('/api/reset-password', [
            'email' => $user->email,
            'token' => $token,
            'password' => 'EvenStronger!456',
            'password_confirmation' => 'EvenStronger!456',
        ])->assertOk();

        $this->withHeaders(['User-Agent' => 'Browser A'])
            ->postJson('/api/mfa/verify', [
                'challenge_token' => $challengeToken,
                'code' => $notification->code,
            ])->assertStatus(401);

        $this->assertDatabaseCount('mfa_challenges', 0);
    }

    public function test_register_normalizes_email_before_uniqueness_check(): void
    {
        User::factory()->create([
            'email' => 'secure@example.com',
        ]);

        $this->postJson('/api/register', [
            'name' => 'Another User',
            'email' => ' Secure@Example.com ',
            'password' => 'StrongPass!123!',
            'password_confirmation' => 'StrongPass!123!',
        ])->assertStatus(202)
            ->assertJsonPath('message', 'If the email is eligible, account setup instructions have been sent.');

        $this->assertSame(1, User::query()->where('email', 'secure@example.com')->count());
    }

    public function test_payload_middleware_rejects_chunked_transfer_encoding_by_default(): void
    {
        $this->withHeaders([
            'Transfer-Encoding' => 'chunked',
        ])->postJson('/api/login', [
            'email' => 'user@example.com',
            'password' => 'StrongPass!123!',
        ])->assertStatus(411);
    }

    public function test_login_response_with_tokens_is_marked_no_store(): void
    {
        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        $response = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ]);

        $response->assertOk()
            ->assertHeader('Pragma', 'no-cache')
            ->assertHeader('Expires', '0');

        $cacheControl = (string) $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('no-cache', $cacheControl);
        $this->assertStringContainsString('must-revalidate', $cacheControl);
        $this->assertStringContainsString('private', $cacheControl);
    }

    public function test_mfa_challenge_response_is_marked_no_store(): void
    {
        Notification::fake();

        $user = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
            'mfa_enabled' => true,
        ]);

        $response = $this->postJson('/api/login', [
            'email' => $user->email,
            'password' => 'StrongPass!123!',
        ]);

        $response->assertStatus(202)
            ->assertHeader('Pragma', 'no-cache')
            ->assertHeader('Expires', '0')
            ->assertJsonPath('mfa_required', true);

        $cacheControl = (string) $response->headers->get('Cache-Control');
        $this->assertStringContainsString('no-store', $cacheControl);
        $this->assertStringContainsString('no-cache', $cacheControl);
        $this->assertStringContainsString('must-revalidate', $cacheControl);
        $this->assertStringContainsString('private', $cacheControl);
    }

    public function test_resend_verification_email_is_cooled_down_per_email(): void
    {
        Notification::fake();
        config()->set('security.verification_email_cooldown_seconds', 300);

        $user = User::factory()->unverified()->create([
            'email' => 'verifycooldown@example.com',
        ]);

        $this->postJson('/api/email/verification-notification', [
            'email' => $user->email,
        ])->assertOk();

        $this->postJson('/api/email/verification-notification', [
            'email' => $user->email,
        ])->assertOk();

        Notification::assertCount(1);
    }

    public function test_password_reset_email_is_cooled_down_per_email(): void
    {
        Notification::fake();
        config()->set('security.password_reset_email_cooldown_seconds', 300);

        $user = User::factory()->create([
            'email' => 'resetcooldown@example.com',
            'email_verified_at' => now(),
        ]);

        $this->postJson('/api/forgot-password', [
            'email' => $user->email,
        ])->assertOk();

        $this->postJson('/api/forgot-password', [
            'email' => $user->email,
        ])->assertOk();

        Notification::assertCount(1);
    }

    public function test_login_failure_audit_logs_are_deduplicated_for_repeated_abuse(): void
    {
        config()->set('security.login_blacklist_threshold', 10);
        config()->set('security.login_rate_limit_per_minute', 100);
        config()->set('security.login_ip_rate_limit_per_minute', 100);
        config()->set('security.audit_log_deduplication_seconds', 300);

        User::factory()->create([
            'email' => 'dedupe@example.com',
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);

        foreach (range(1, 3) as $attempt) {
            $this->postJson('/api/login', [
                'email' => 'dedupe@example.com',
                'password' => 'wrong-password',
            ])->assertStatus(422);
        }

        $this->assertSame(1, AuthAuditLog::query()->where('event', 'login_failed')->count());
    }

    public function test_admin_can_view_tenant_audit_logs(): void
    {
        $admin = User::factory()->create([
            'password' => 'StrongPass!123!',
            'email_verified_at' => now(),
        ]);
        User::query()->whereKey($admin->id)->update(['role' => Role::ADMIN->value]);
        $admin->refresh();

        AuthAuditLog::query()->create([
            'tenant_id' => $admin->tenant_id,
            'user_id' => $admin->id,
            'event' => 'login_success',
            'device_name' => 'browser',
            'ip_address' => '127.0.0.1',
            'user_agent' => 'PHPUnit',
            'metadata' => ['source' => 'test'],
            'occurred_at' => now(),
        ]);

        Sanctum::actingAs($admin, ['audit:read', 'admin:users:read']);
        $this->getJson('/api/admin/audit-logs')
            ->assertOk()
            ->assertJsonStructure(['data', 'meta'])
            ->assertJsonFragment(['event' => 'login_success'])
            ->assertJsonFragment(['ip_address' => '127.0.x.x'])
            ->assertJsonFragment(['user_agent' => 'PHPUnit'])
            ->assertJsonMissingPath('data.0.user.tenant_id')
            ->assertJsonMissingPath('data.0.user.mfa_enabled')
            ->assertJsonMissingPath('data.0.user.has_verified_email')
            ->assertJsonMissingPath('data.0.user.email_verified_at');
    }
}