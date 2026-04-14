<?php

namespace App\Http\Resources;

use App\Models\User;
use Illuminate\Database\Eloquent\Collection as EloquentCollection;
use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;
use Illuminate\Support\Collection;

class MessageResource extends JsonResource
{
    public function toArray(Request $request): array
    {
        $payload = $this->resource;

        if (($payload['user'] ?? null) instanceof User) {
            $payload['user'] = (new UserResource($payload['user']))->resolve($request);
        }

        if (($payload['users'] ?? null) instanceof Collection || ($payload['users'] ?? null) instanceof EloquentCollection) {
            $payload['users'] = UserResource::collection($payload['users'])->resolve($request);
        }

        return $payload;
    }
}