<?php

namespace App\Http\Resources;

use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

class AdminUserMessageResource extends JsonResource
{
    public function toArray(Request $request): array
    {
        $payload = $this->resource;

        if (($payload['user'] ?? null) instanceof User) {
            $payload['user'] = (new AdminUserResource($payload['user']))->resolve($request);
        }

        return $payload;
    }
}