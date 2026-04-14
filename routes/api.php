<?php

use App\Http\Controllers\AuthController;
use App\Http\Controllers\AuthAuditLogController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\PasswordResetController;
use App\Http\Controllers\UserController;
use Illuminate\Support\Facades\Route;

Route::middleware('throttle:auth-register')->post('/register', [AuthController::class, 'register']);
Route::middleware('throttle:auth-login')->post('/login', [AuthController::class, 'login']);
Route::middleware('throttle:auth-mfa')->post('/mfa/verify', [AuthController::class, 'verifyMfa']);
Route::middleware('throttle:auth-refresh')->post('/refresh', [AuthController::class, 'refresh']);
Route::middleware('throttle:auth-password-reset-link')->post('/forgot-password', [PasswordResetController::class, 'sendResetLink']);
Route::middleware('throttle:auth-password-reset')->post('/reset-password', [PasswordResetController::class, 'reset']);
Route::middleware('throttle:auth-verification-resend')->post('/email/verification-notification', [AuthController::class, 'resendVerificationEmail'])
    ->name('verification.send');
Route::middleware(['signed', 'throttle:6,1'])->get('/email/verify/{id}/{hash}', [AuthController::class, 'verifyEmail'])
    ->name('verification.verify');

Route::middleware(['auth:sanctum', 'throttle:auth-protected'])->group(function () {
    Route::post('/logout', [AuthController::class, 'logout']);
    Route::get('/me', [AuthController::class, 'me']);
    Route::get('/dashboard', [DashboardController::class, 'show'])->middleware('abilities:dashboard:read');
    Route::get('/admin/dashboard', [DashboardController::class, 'admin'])->middleware(['abilities:admin:dashboard:read', 'role:admin']);
    Route::post('/mfa/enable', [AuthController::class, 'enableMfa'])->middleware('abilities:mfa:manage');
    Route::post('/mfa/disable', [AuthController::class, 'disableMfa'])->middleware('abilities:mfa:manage');
    Route::get('/users/{user}', [UserController::class, 'show'])
        ->middleware(['ability:users:self:read,users:tenant:read,users:all:read', 'can:view,user']);
    Route::get('/admin/users', [UserController::class, 'index'])->middleware('abilities:admin:users:read');
    Route::get('/admin/audit-logs', [AuthAuditLogController::class, 'index'])->middleware('abilities:audit:read');
});