<?php

namespace KhalsaJio\SuspiciousLogin\Presets;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Actions\NotifyUserAction;
use KhalsaJio\SuspiciousLogin\Checks\CountryCheck;
use KhalsaJio\SuspiciousLogin\Checks\CredentialStuffingCheck;
use KhalsaJio\SuspiciousLogin\Checks\FailedAttemptsCheck;
use KhalsaJio\SuspiciousLogin\Checks\ImpossibleTravelCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewCountryCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewDeviceCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewIpCheck;
use KhalsaJio\SuspiciousLogin\Checks\SuspiciousUserAgentCheck;

/**
 * Notifies members about suspicious logins, but never blocks them.
 */
class DefaultPreset extends Preset
{
    public function checks(): array
    {
        return [
            NewDeviceCheck::new()->score(25),
            NewIpCheck::new()->score(10),
            NewCountryCheck::new()->score(30),
            ImpossibleTravelCheck::new()->score(60),
            FailedAttemptsCheck::new()->threshold(5)->withinMinutes(15)->score(30),
            CredentialStuffingCheck::new()->threshold(5)->score(40),
            SuspiciousUserAgentCheck::new()->score(20),
            CountryCheck::new()->score(50),
        ];
    }

    public function onMediumRisk(): Action|array
    {
        return NotifyUserAction::new();
    }

    public function onHighRisk(): Action|array
    {
        return NotifyUserAction::new();
    }
}
