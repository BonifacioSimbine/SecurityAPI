<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('refresh_tokens', function (Blueprint $table) {
            $table->foreignId('access_token_id')->nullable()->after('user_id')->constrained('personal_access_tokens')->cascadeOnDelete();
            $table->string('device_name', 100)->nullable()->after('access_token_id');
        });
    }

    public function down(): void
    {
        Schema::table('refresh_tokens', function (Blueprint $table) {
            $table->dropConstrainedForeignId('access_token_id');
            $table->dropColumn('device_name');
        });
    }
};