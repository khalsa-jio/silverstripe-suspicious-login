<?php

namespace KhalsaJio\SuspiciousLogin\Fingerprinters;

use SilverStripe\Control\Cookie;
use SilverStripe\Control\Director;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Config\Configurable;

/**
 * Identifies a device by a random ID in a long-lived HTTP-only cookie. Only a hash of the
 * ID is stored, so the database alone can't be used to impersonate a device.
 */
class CookieFingerprinter implements DeviceFingerprinter
{
    use Configurable;

    private static string $cookie_name = 'suspicious_login_device';

    private static int $cookie_lifetime_days = 365;

    public function fingerprint(HTTPRequest $request): string
    {
        $cookieName = static::config()->get('cookie_name');
        $deviceId = Cookie::get($cookieName);

        if (!is_string($deviceId) || !preg_match('/^[a-f0-9]{32}$/', $deviceId)) {
            $deviceId = bin2hex(random_bytes(16));
        }

        Cookie::set(
            $cookieName,
            $deviceId,
            static::config()->get('cookie_lifetime_days'),
            null,
            null,
            Director::is_https($request),
            true,
            Cookie::SAMESITE_LAX
        );

        return hash('sha256', $deviceId);
    }
}
