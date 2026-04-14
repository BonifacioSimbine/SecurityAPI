<?php

namespace App\Http\Controllers;

use App\Http\Resources\AdminUserCollection;
use App\Http\Resources\AdminUserMessageResource;
use App\Http\Resources\MessageResource;
use App\Models\User;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function index(Request $request): JsonResponse
    {
        $user = $request->user();

        if (! $user instanceof User || ! $user->isAdmin()) {
            return (new MessageResource([
                'message' => 'You do not have the required role for this action.',
            ]))->response()->setStatusCode(403);
        }

        $users = User::query()
            ->where('tenant_id', $user->tenant_id)
            ->latest()
            ->paginate(15);

        return (new AdminUserCollection($users))
            ->additional(['message' => 'Users retrieved successfully.'])
            ->response();
    }

    public function show(Request $request, User $user): JsonResponse
    {
        $viewer = $request->user();

        if ($viewer instanceof User && $viewer->isAdmin() && ! $viewer->is($user)) {
            return (new AdminUserMessageResource([
                'message' => 'User retrieved successfully.',
                'user' => $user,
            ]))->response();
        }

        return (new MessageResource([
            'message' => 'User retrieved successfully.',
            'user' => $user,
        ]))->response();
    }
}