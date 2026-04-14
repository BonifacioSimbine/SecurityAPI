<?php

namespace App\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\ResourceCollection;

class AuthAuditLogCollection extends ResourceCollection
{
    public $collects = AdminAuthAuditLogResource::class;

    public function toArray(Request $request): array
    {
        return [
            'data' => AdminAuthAuditLogResource::collection($this->collection)->resolve($request),
            'meta' => [
                'current_page' => $this->resource->currentPage(),
                'last_page' => $this->resource->lastPage(),
                'per_page' => $this->resource->perPage(),
                'total' => $this->resource->total(),
            ],
        ];
    }
}