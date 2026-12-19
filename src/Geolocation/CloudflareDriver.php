<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

/**
 * Reads the location headers Cloudflare adds to proxied requests. CF-IPCountry is
 * always present. City and coordinates need the "Add visitor location headers"
 * managed transform.
 *
 * Only use this when every request reaches the site through Cloudflare,
 * otherwise a client can send these headers itself.
 */
class CloudflareDriver implements GeolocationDriver
{
    public function locate(string $ip): ?Location
    {
        $request = SuspiciousLogin::currentRequest();
        $countryCode = $request->getHeader('CF-IPCountry');

        if (!$countryCode || in_array(strtoupper($countryCode), ['XX', 'T1'], true)) {
            return null;
        }

        $latitude = $request->getHeader('CF-IPLatitude');
        $longitude = $request->getHeader('CF-IPLongitude');

        return new Location(
            countryCode: strtoupper(substr($countryCode, 0, 2)),
            city: $request->getHeader('CF-IPCity') ?: null,
            latitude: is_numeric($latitude) ? (float) $latitude : null,
            longitude: is_numeric($longitude) ? (float) $longitude : null,
        );
    }
}
