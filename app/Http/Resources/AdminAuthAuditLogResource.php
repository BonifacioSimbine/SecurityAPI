<?php

namespace App\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\JsonResource;

class AdminAuthAuditLogResource extends JsonResource
{
    public function toArray(Request $request): array
    {
        return [
            'id' => $this->id,
            'event' => $this->event,
            'device_name' => $this->device_name,
            'ip_address' => $this->maskedIpAddress(),
            'user_agent' => $this->maskedUserAgent(),
            'metadata' => $this->sanitizedMetadata(),
            'occurred_at' => $this->occurred_at?->toISOString(),
            'user' => $this->whenLoaded('user', fn () => new AdminUserResource($this->user)),
        ];
    }

    private function maskedIpAddress(): ?string
    {
        if (! is_string($this->ip_address) || $this->ip_address === '') {
            return null;
        }

        if (filter_var($this->ip_address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $parts = explode('.', $this->ip_address);

            return count($parts) === 4 ? $parts[0].'.'.$parts[1].'.x.x' : null;
        }

        if (filter_var($this->ip_address, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $parts = explode(':', $this->ip_address);
            $visible = array_slice($parts, 0, 4);

            return implode(':', $visible).':x:x:x:x';
        }

        return null;
    }

    private function maskedUserAgent(): ?string
    {
        if (! is_string($this->user_agent) || trim($this->user_agent) === '') {
            return null;
        }

        return mb_substr(trim($this->user_agent), 0, 80);
    }

    private function sanitizedMetadata(): array
    {
        $metadata = is_array($this->metadata) ? $this->metadata : [];
        $allowedKeys = [
            'attempts',
            'remaining_attempts',
            'checks',
            'source',
        ];

        return array_intersect_key($metadata, array_flip($allowedKeys));
    }
}