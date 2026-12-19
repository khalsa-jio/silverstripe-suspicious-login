<?php

namespace KhalsaJio\SuspiciousLogin\Fingerprinters;

use SilverStripe\Control\HTTPRequest;

interface DeviceFingerprinter
{
    public function fingerprint(HTTPRequest $request): string;
}
