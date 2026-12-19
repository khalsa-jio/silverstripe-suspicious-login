<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

/**
 * Flags logins from blocked countries, or from countries outside the allowed list.
 * Without onlyAllow(), the allowed list is the member's "Allowed login countries"
 * field, or the site-wide `allowed_countries` config when that is empty.
 */
class CountryCheck extends Check
{
    protected int $score = 50;

    /** @var array<int, string> */
    protected array $allowedCountries = [];

    /** @var array<int, string> */
    protected array $blockedCountries = [];

    /** @param array<int, string> $countryCodes */
    public function onlyAllow(array $countryCodes): static
    {
        $this->allowedCountries = array_map(strtoupper(...), $countryCodes);

        return $this;
    }

    /** @param array<int, string> $countryCodes */
    public function block(array $countryCodes): static
    {
        $this->blockedCountries = array_map(strtoupper(...), $countryCodes);

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        $country = $attempt->CountryCode;

        if (!$country) {
            return $this->pass();
        }

        if (in_array($country, $this->blockedCountries, true)) {
            return $this->flag(_t(
                __CLASS__ . '.BLOCKED',
                'Login from a blocked country ({country})',
                ['country' => $country]
            ));
        }

        $allowed = $this->allowedCountries ?: SuspiciousLogin::singleton()->allowedCountriesFor($attempt->Member());

        if ($allowed === [] || in_array($country, $allowed, true)) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.NOT_ALLOWED',
            'Login from a country that is not allowed ({country})',
            ['country' => $country]
        ));
    }
}
