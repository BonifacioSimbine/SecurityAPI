<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('mfa_challenges', function (Blueprint $table) {
            $table->string('code_hash', 255)->change();
        });
    }

    public function down(): void
    {
        Schema::table('mfa_challenges', function (Blueprint $table) {
            $table->string('code_hash', 64)->change();
        });
    }
};