<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class ImpossibleTravelCheck extends Check
{
    protected int $score = 60;

    protected int $maxSpeedInKilometersPerHour = 900;

    /*
     * IP geolocation is often off by tens or hundreds of kilometers,
     * so short distances are never considered impossible travel.
     */
    protected int $minimumDistanceInKilometers = 300;

    public function maxSpeedInKilometersPerHour(int $speed): static
    {
        $this->maxSpeedInKilometersPerHour = $speed;

        return $this;
    }

    public function minimumDistanceInKilometers(int $distance): static
    {
        $this->minimumDistanceInKilometers = $distance;

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        $location = $attempt->getLocation();

        if (!$attempt->MemberID || !$location?->hasCoordinates()) {
            return $this->pass();
        }

        /** @var ?SuspiciousLoginAttempt $previousLogin */
        $previousLogin = SuspiciousLoginAttempt::trusted($attempt->history())
            ->filter('HasCoordinates', true)
            ->sort(['Created' => 'DESC', 'ID' => 'DESC'])
            ->first();

        if (!$previousLogin) {
            return $this->pass();
        }

        $distance = $previousLogin->getLocation()->distanceInKilometersTo($location);

        if ($distance < $this->minimumDistanceInKilometers) {
            return $this->pass();
        }

        $seconds = abs($attempt->getCreatedTimestamp() - $previousLogin->getCreatedTimestamp());
        $hours = max($seconds, 1) / 3600;

        if ($distance / $hours <= $this->maxSpeedInKilometersPerHour) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'Impossible travel: {distance} km from the previous login ({place}) in {minutes} minutes',
            [
                'distance' => round($distance),
                'place' => $previousLogin->City ?: $previousLogin->CountryCode,
                'minutes' => round($hours * 60),
            ]
        ));
    }
}
