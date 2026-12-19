<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

/**
 * Flags a login when the member logged in from another country shortly before,
 * even when both countries are known for the member.
 */
class MultipleCountriesCheck extends Check
{
    protected int $score = 40;

    protected int $minutes = 60;

    public function withinMinutes(int $minutes): static
    {
        $this->minutes = $minutes;

        return $this;
    }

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

        $since = $attempt->getCreatedTimestamp() - $this->minutes * 60;

        $loggedInFromAnotherCountry = SuspiciousLoginAttempt::since(
            SuspiciousLoginAttempt::trusted($attempt->history()),
            $since
        )
            ->filter('CountryCode:not', null)
            ->exclude('CountryCode', $attempt->CountryCode)
            ->exists();

        if (!$loggedInFromAnotherCountry) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'Logins from multiple countries in the last {minutes} minutes',
            ['minutes' => $this->minutes]
        ));
    }
}
