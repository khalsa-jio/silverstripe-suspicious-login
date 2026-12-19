<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class NewDeviceCheck extends Check
{
    protected int $score = 25;

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->MemberID) {
            return $this->pass();
        }

        $trustedLogins = SuspiciousLoginAttempt::trusted($attempt->history());

        if (!$trustedLogins->exists()) {
            return $this->pass();
        }

        if ($trustedLogins->filter('DeviceFingerprint', $attempt->DeviceFingerprint)->exists()) {
            return $this->pass();
        }

        return $this->flag(_t(__CLASS__ . '.REASON', 'Login from a new device'));
    }
}
