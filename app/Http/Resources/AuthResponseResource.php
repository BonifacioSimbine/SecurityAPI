<?php

namespace App\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

class AuthResponseResource extends JsonResource
{
    public function toArray(Request $request): array
    {
        return [
            'message' => $this['message'],
            'user' => (new UserResource($this['user']))->resolve($request),
            'access_token' => $this['access_token'],
            'token_type' => $this['token_type'],
            'expires_in' => $this['expires_in'],
            'refresh_token' => $this['refresh_token'],
            'refresh_token_expires_in' => $this['refresh_token_expires_in'],
            'abilities' => $this['abilities'],
            'device_name' => $this['device_name'],
        ];
    }
}