<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureJsonPayloadWithinLimit
{
    public function handle(Request $request, Closure $next): Response
    {
        $maxBytes = (int) config('security.max_api_payload_kb') * 1024;
        $contentLength = $this->declaredContentLength($request);

        if ($contentLength !== null && $contentLength > $maxBytes) {
            return $this->payloadTooLargeResponse();
        }

        if (! (bool) config('security.allow_chunked_api_payloads') && $this->usesChunkedTransferEncoding($request)) {
            return $this->payloadLengthRequiredResponse();
        }

        if ($this->actualContentLength($request) > $maxBytes) {
            return $this->payloadTooLargeResponse();
        }

        return $next($request);
    }

    private function declaredContentLength(Request $request): ?int
    {
        $contentLength = $request->headers->get('Content-Length');

        if (! is_string($contentLength) || trim($contentLength) === '' || ! ctype_digit(trim($contentLength))) {
            $contentLength = $request->server('CONTENT_LENGTH');
        }

        if (! is_string($contentLength) || trim($contentLength) === '' || ! ctype_digit(trim($contentLength))) {
            return null;
        }

        return (int) trim($contentLength);
    }

    private function usesChunkedTransferEncoding(Request $request): bool
    {
        $transferEncoding = strtolower(trim((string) $request->headers->get('Transfer-Encoding', '')));

        return $transferEncoding !== '' && str_contains($transferEncoding, 'chunked');
    }

    private function actualContentLength(Request $request): int
    {
        return strlen($request->getContent());
    }

    private function payloadTooLargeResponse(): JsonResponse
    {
        return response()->json([
            'message' => 'Request payload too large.'
        ], 413);
    }

    private function payloadLengthRequiredResponse(): JsonResponse
    {
        return response()->json([
            'message' => 'Chunked transfer encoding is not allowed for API requests.'
        ], 411);
    }
}