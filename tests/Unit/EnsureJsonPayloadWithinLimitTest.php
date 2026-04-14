<?php

namespace Tests\Unit;

use App\Http\Middleware\EnsureJsonPayloadWithinLimit;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;
use Tests\TestCase;

class EnsureJsonPayloadWithinLimitTest extends TestCase
{
    public function test_rejects_declared_oversized_requests_without_reading_body(): void
    {
        config()->set('security.max_api_payload_kb', 1);

        $request = Request::create('/api/login', 'POST', server: [
            'CONTENT_TYPE' => 'application/json',
        ]);
        $request->headers->set('Content-Length', '4096');

        $response = (new EnsureJsonPayloadWithinLimit())->handle($request, fn () => new Response('ok', 200));

        $this->assertSame(413, $response->getStatusCode());
    }

    public function test_rejects_oversized_requests_based_on_actual_body_size_when_length_is_missing(): void
    {
        config()->set('security.max_api_payload_kb', 1);

        $request = Request::create(
            '/api/login',
            'POST',
            server: [
                'CONTENT_TYPE' => 'application/json',
            ],
            content: str_repeat('a', 2048)
        );
        $request->headers->remove('Content-Length');
        $request->server->remove('CONTENT_LENGTH');

        $response = (new EnsureJsonPayloadWithinLimit())->handle($request, fn () => new Response('ok', 200));

        $this->assertSame(413, $response->getStatusCode());
    }
}