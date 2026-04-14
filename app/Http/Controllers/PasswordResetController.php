<?php

namespace App\Http\Controllers;

use App\Http\Resources\MessageResource;
use App\Models\User;
use Illuminate\Auth\Events\PasswordReset;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Facades\Password;
use Illuminate\Support\Str;
use Illuminate\Validation\Rules\Password as PasswordRule;

class PasswordResetController extends Controller
{
    public function sendResetLink(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'email' => 'required|string|email|max:255',
        ]);

        $email = Str::lower(trim($validated['email']));

        if ($this->shouldDispatchResetEmail($email)) {
            Password::sendResetLink([
                'email' => $email,
            ]);
        }

        return (new MessageResource([
            'message' => 'If the account exists, a password reset link has been sent.',
        ]))->response();
    }

    public function reset(Request $request): JsonResponse
    {
        $validated = $request->validate([
            'token' => 'required|string',
            'email' => 'required|string|email|max:255',
            'password' => ['required', 'string', 'confirmed', PasswordRule::min(12)->letters()->mixedCase()->numbers()->symbols()],
        ]);

        $status = Password::reset([
            'email' => Str::lower(trim($validated['email'])),
            'password' => $validated['password'],
            'token' => $validated['token'],
        ], function (User $user, string $password): void {
            $user->forceFill([
                'password' => Hash::make($password),
                'remember_token' => Str::random(60),
            ])->save();

            $user->revokeAccessTokens();
            $user->revokeRefreshTokens();
            $user->mfaChallenges()->delete();

            event(new PasswordReset($user));
        });

        $statusCode = $status === Password::PASSWORD_RESET ? 200 : 422;
        $message = $status === Password::PASSWORD_RESET
            ? 'Password reset successfully.'
            : 'Password reset could not be completed.';

        return (new MessageResource([
            'message' => $message,
        ]))->response()->setStatusCode($statusCode);
    }

    private function shouldDispatchResetEmail(string $email): bool
    {
        $ttlSeconds = (int) config('security.password_reset_email_cooldown_seconds');

        if ($ttlSeconds < 1) {
            return true;
        }

        return Cache::add('auth:email:password-reset:'.sha1($email), true, now()->addSeconds($ttlSeconds));
    }
}