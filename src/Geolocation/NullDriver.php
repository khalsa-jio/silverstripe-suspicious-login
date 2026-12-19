<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

class NullDriver implements GeolocationDriver
{
    public function locate(string $ip): ?Location
    {
        return null;
    }
}
