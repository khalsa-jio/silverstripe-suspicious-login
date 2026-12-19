<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

interface GeolocationDriver
{
    public function locate(string $ip): ?Location;
}
