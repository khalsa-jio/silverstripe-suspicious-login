<?php

namespace KhalsaJio\SuspiciousLogin\Fingerprinters;

use SilverStripe\Control\HTTPRequest;

/**
 * Identifies a device by its user agent without version numbers. Browsers with the same
 * user agent look like the same device. Use it when cookies aren't available.
 */
class UserAgentFingerprinter implements DeviceFingerprinter
{
    public function fingerprint(HTTPRequest $request): string
    {
        $userAgentWithoutVersions = preg_replace('/\d+([._]\d+)+/', '', (string) $request->getHeader('User-Agent'));

        return hash('sha256', $userAgentWithoutVersions);
    }
}
