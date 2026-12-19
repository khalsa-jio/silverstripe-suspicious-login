<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use DateTimeImmutable;
use DateTimeZone;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

/**
 * Flags a login at an hour of the day at which the member has never logged in before.
 */
class UnusualTimeCheck extends Check
{
    protected int $score = 15;

    protected int $minimumLogins = 10;

    protected int $toleranceInHours = 2;

    protected ?string $timezone = null;

    public function minimumLogins(int $logins): static
    {
        $this->minimumLogins = $logins;

        return $this;
    }

    public function toleranceInHours(int $hours): static
    {
        $this->toleranceInHours = $hours;

        return $this;
    }

    public function timezone(string $timezone): static
    {
        $this->timezone = $timezone;

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->MemberID) {
            return $this->pass();
        }

        $previousLogins = SuspiciousLoginAttempt::trusted($attempt->history())
            ->sort(['Created' => 'DESC', 'ID' => 'DESC'])
            ->limit(100);

        $previousLoginHours = [];
        /** @var SuspiciousLoginAttempt $previous */
        foreach ($previousLogins as $previous) {
            $previousLoginHours[] = $this->hourOf($previous->getCreatedTimestamp());
        }

        if (count($previousLoginHours) < $this->minimumLogins) {
            return $this->pass();
        }

        $hour = $this->hourOf($attempt->getCreatedTimestamp());

        foreach ($previousLoginHours as $previousHour) {
            $difference = abs($previousHour - $hour);

            if (min($difference, 24 - $difference) <= $this->toleranceInHours) {
                return $this->pass();
            }
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'Login at an unusual time ({hour}:00)',
            ['hour' => $hour]
        ));
    }

    protected function hourOf(int $timestamp): int
    {
        $timezone = new DateTimeZone($this->timezone ?? date_default_timezone_get());

        return (int) (new DateTimeImmutable('@' . $timestamp))->setTimezone($timezone)->format('G');
    }
}
