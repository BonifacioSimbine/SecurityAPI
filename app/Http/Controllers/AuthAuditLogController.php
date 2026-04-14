<?php

namespace App\Http\Controllers;

use App\Http\Resources\AuthAuditLogCollection;
use App\Models\AuthAuditLog;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AuthAuditLogController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User || ! $user->isAdmin()) {
            return response()->json(['message' => 'You do not have the required role for this action.'], 403);
        }

        $logs = AuthAuditLog::query()
            ->with('user')
            ->where('tenant_id', $user->tenant_id)
            ->latest('occurred_at')
            ->paginate(20);

        return (new AuthAuditLogCollection($logs))->response();
    }
}