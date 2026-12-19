<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use SilverStripe\Dev\TestOnly;

class FakeGeolocationDriver implements GeolocationDriver, TestOnly
{
    /** @var array<string, Location> */
    public static array $locations = [];

    public function locate(string $ip): ?Location
    {
        return static::$locations[$ip] ?? null;
    }
}
