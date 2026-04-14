<?php

namespace App\Http\Controllers;

use App\Models\AuthAuditLog;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class DashboardController extends Controller
{
    public function show(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return response()->json(['message' => 'User not authenticated.'], 401);
        }

        return response()->json([
            'message' => 'Dashboard retrieved successfully.',
            'dashboard' => [
                'user' => [
                    'id' => $user->id,
                    'name' => $user->name,
                    'email' => $user->email,
                    'role' => $user->role?->value ?? $user->role,
                    'mfa_enabled' => (bool) $user->mfa_enabled,
                    'has_verified_email' => $user->hasVerifiedEmail(),
                ],
                'tenant' => [
                    'id' => $user->tenant_id,
                ],
                'security' => [
                    'active_access_tokens' => $user->tokens()->count(),
                    'active_refresh_tokens' => $user->refreshTokens()->whereNull('revoked_at')->count(),
                    'recent_auth_events' => AuthAuditLog::query()
                        ->where('user_id', $user->id)
                        ->latest('occurred_at')
                        ->limit(5)
                        ->get(['event', 'occurred_at'])
                        ->map(fn (AuthAuditLog $log): array => [
                            'event' => $log->event,
                            'occurred_at' => $log->occurred_at?->toISOString(),
                        ])
                        ->values(),
                ],
            ],
        ]);
    }

    public function admin(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User) {
            return response()->json(['message' => 'User not authenticated.'], 401);
        }

        return response()->json([
            'message' => 'Admin dashboard retrieved successfully.',
            'dashboard' => [
                'tenant' => [
                    'id' => $user->tenant_id,
                    'users_count' => User::query()->where('tenant_id', $user->tenant_id)->count(),
                    'admins_count' => User::query()
                        ->where('tenant_id', $user->tenant_id)
                        ->where('role', 'admin')
                        ->count(),
                ],
                'security' => [
                    'audit_events_count' => AuthAuditLog::query()->where('tenant_id', $user->tenant_id)->count(),
                    'recent_audit_events' => AuthAuditLog::query()
                        ->where('tenant_id', $user->tenant_id)
                        ->latest('occurred_at')
                        ->limit(10)
                        ->get(['event', 'occurred_at'])
                        ->map(fn (AuthAuditLog $log): array => [
                            'event' => $log->event,
                            'occurred_at' => $log->occurred_at?->toISOString(),
                        ])
                        ->values(),
                ],
            ],
        ]);
    }
}