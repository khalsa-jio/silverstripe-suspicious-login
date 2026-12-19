<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

class NewCountryCheck extends Check
{
    protected int $score = 30;

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->MemberID || !$attempt->CountryCode) {
            return $this->pass();
        }

        // Countries an admin allowed for this member are expected, not suspicious
        $allowedCountries = SuspiciousLogin::singleton()->allowedCountriesFor($attempt->Member());
        if (in_array($attempt->CountryCode, $allowedCountries, true)) {
            return $this->pass();
        }

        $trustedLoginsWithCountry = SuspiciousLoginAttempt::trusted($attempt->history())
            ->filter('CountryCode:not', null);

        if (!$trustedLoginsWithCountry->exists()) {
            return $this->pass();
        }

        if ($trustedLoginsWithCountry->filter('CountryCode', $attempt->CountryCode)->exists()) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'Login from a new country ({country})',
            ['country' => $attempt->CountryCode]
        ));
    }
}
