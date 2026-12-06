<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\DB;

class DemoVulnController
{
    public function searchUser(string $email)
    {
        // Intentional insecure pattern for SAST demonstration
        $rows = DB::select("SELECT * FROM users WHERE email = '" . $email . "'");
        return $rows;
    }

    public function legacyToken(string $raw)
    {
        return md5($raw);
    }
}
