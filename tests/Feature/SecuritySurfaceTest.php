<?php

namespace Tests\Feature;

use Tests\TestCase;

class SecuritySurfaceTest extends TestCase
{
    public function test_public_health_endpoint_is_not_exposed(): void
    {
        $this->get('/up')->assertNotFound();
    }

    public function test_api_responses_include_defensive_security_headers(): void
    {
        $response = $this->postJson('/api/login', [
            'email' => 'not-an-email',
            'password' => 'wrong-password',
        ]);

        $response->assertStatus(422)
            ->assertHeader('X-Content-Type-Options', 'nosniff')
            ->assertHeader('X-Frame-Options', 'DENY')
            ->assertHeader('Referrer-Policy', 'no-referrer')
            ->assertHeader(
                'Permissions-Policy',
                'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()'
            );
    }

    public function test_sanctum_default_stateful_domains_are_split_correctly(): void
    {
        $stateful = config('sanctum.stateful');

        $this->assertIsArray($stateful);
        $this->assertContains('localhost', $stateful);
        $this->assertContains('localhost:3000', $stateful);
        $this->assertContains('127.0.0.1', $stateful);
        $this->assertContains('127.0.0.1:8000', $stateful);
        $this->assertContains('::1', $stateful);
        $this->assertNotContains('::1localhost:8000', $stateful);
    }
}