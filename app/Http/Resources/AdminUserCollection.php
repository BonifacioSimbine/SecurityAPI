<?php

namespace App\Http\Resources;

use Illuminate\Http\Request;
use Illuminate\Http\Resources\Json\ResourceCollection;

class AdminUserCollection extends ResourceCollection
{
    public $collects = AdminUserResource::class;

    public function toArray(Request $request): array
    {
        return [
            'data' => AdminUserResource::collection($this->collection)->resolve($request),
            'meta' => [
                'current_page' => $this->resource->currentPage(),
                'last_page' => $this->resource->lastPage(),
                'per_page' => $this->resource->perPage(),
                'total' => $this->resource->total(),
                'from' => $this->resource->firstItem(),
                'to' => $this->resource->lastItem(),
            ],
        ];
    }

    public function paginationInformation(Request $request, array $paginated, array $default): array
    {
        $default['links'] = [
            'first' => $this->relativePageUrl($request, 1),
            'last' => $this->relativePageUrl($request, $this->resource->lastPage()),
            'prev' => $this->resource->currentPage() > 1 ? $this->relativePageUrl($request, $this->resource->currentPage() - 1) : null,
            'next' => $this->resource->hasMorePages() ? $this->relativePageUrl($request, $this->resource->currentPage() + 1) : null,
        ];

        return $default;
    }

    private function relativePageUrl(Request $request, int $page): string
    {
        $query = array_merge($request->query(), ['page' => $page]);
        $queryString = http_build_query($query);

        return $request->path().($queryString !== '' ? '?'.$queryString : '');
    }
}