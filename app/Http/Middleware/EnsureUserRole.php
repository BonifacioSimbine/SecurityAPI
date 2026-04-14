<?php

namespace App\Http\Middleware;

use App\Enums\Role;
use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureUserRole
{
    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $user = $request->user();

        if ($user === null) {
            return $this->forbiddenResponse('User not authenticated.');
        }

        $allowedRoles = array_map(static fn (string $role): string => strtolower(trim($role)), $roles);
        $userRole = $user->role instanceof Role ? $user->role->value : (string) $user->role;

        if (! in_array(strtolower($userRole), $allowedRoles, true)) {
            return $this->forbiddenResponse('You do not have the required role for this action.');
        }

        return $next($request);
    }

    private function forbiddenResponse(string $message): JsonResponse
    {
        return response()->json(['message' => $message], 403);
    }
}