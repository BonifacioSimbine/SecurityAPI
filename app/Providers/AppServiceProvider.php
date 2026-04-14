<?php

namespace App\Providers;

use App\Models\User;
use App\Policies\UserPolicy;
use Illuminate\Auth\Notifications\ResetPassword;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Illuminate\Support\Str;

class AppServiceProvider extends ServiceProvider
{
    /**
     * Register any application services.
     */
    public function register(): void
    {
        //
    }

    /**
     * Bootstrap any application services.
     */
    public function boot(): void
    {
        JsonResource::withoutWrapping();

        Gate::policy(User::class, UserPolicy::class);

        ResetPassword::createUrlUsing(function (User $user, string $token): string {
            $baseUrl = rtrim((string) env('FRONTEND_URL', config('app.url')), '/');

            return $baseUrl.'/reset-password#token='.urlencode($token).'&email='.urlencode($user->getEmailForPasswordReset());
        });

        RateLimiter::for('api', function (Request $request) {
            return Limit::perMinute((int) config('security.api_rate_limit_per_minute'))
                ->by($request->user()?->id ?: $request->ip());
        });

        RateLimiter::for('auth-login', function (Request $request) {
            return [
                Limit::perMinute((int) config('security.login_rate_limit_per_minute'))
                    ->by(Str::lower((string) $request->input('email')).'|'.$request->ip()),
                Limit::perMinute((int) config('security.login_ip_rate_limit_per_minute'))
                    ->by($request->ip()),
            ];
        });

        RateLimiter::for('auth-register', function (Request $request) {
            return Limit::perHour((int) config('security.register_rate_limit_per_hour'))
                ->by($request->ip());
        });

        RateLimiter::for('auth-refresh', function (Request $request) {
            return Limit::perMinute((int) config('security.refresh_rate_limit_per_minute'))
                ->by($request->ip());
        });

        RateLimiter::for('auth-protected', function (Request $request) {
            return Limit::perMinute((int) config('security.authenticated_rate_limit_per_minute'))
                ->by($request->user()?->id ?: $request->ip());
        });

        RateLimiter::for('auth-verification-resend', function (Request $request) {
            return Limit::perMinute((int) config('security.verification_resend_rate_limit_per_minute'))
                ->by(Str::lower((string) $request->input('email')).'|'.$request->ip());
        });

        RateLimiter::for('auth-password-reset-link', function (Request $request) {
            return Limit::perMinute((int) config('security.password_reset_link_rate_limit_per_minute'))
                ->by(Str::lower((string) $request->input('email')).'|'.$request->ip());
        });

        RateLimiter::for('auth-password-reset', function (Request $request) {
            return Limit::perMinute((int) config('security.password_reset_rate_limit_per_minute'))
                ->by(Str::lower((string) $request->input('email')).'|'.$request->ip());
        });

        RateLimiter::for('auth-mfa', function (Request $request) {
            return Limit::perMinute((int) config('security.mfa_rate_limit_per_minute'))
                ->by($request->ip().'|'.Str::lower((string) $request->input('challenge_token')));
        });
    }
}
