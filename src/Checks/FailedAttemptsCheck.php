<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class FailedAttemptsCheck extends Check
{
    protected int $score = 30;

    protected int $threshold = 5;

    protected int $minutes = 15;

    public function threshold(int $failedAttempts): static
    {
        $this->threshold = $failedAttempts;

        return $this;
    }

    public function withinMinutes(int $minutes): static
    {
        $this->minutes = $minutes;

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->MemberID) {
            return $this->pass();
        }

        $since = $attempt->getCreatedTimestamp() - $this->minutes * 60;

        $failedAttempts = SuspiciousLoginAttempt::since(
            SuspiciousLoginAttempt::failed($attempt->history()),
            $since
        )->count();

        if ($failedAttempts < $this->threshold) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            '{count} failed login attempts in the last {minutes} minutes',
            ['count' => $failedAttempts, 'minutes' => $this->minutes]
        ));
    }
}
