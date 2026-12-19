<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class NewIpCheck extends Check
{
    protected int $score = 10;

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->MemberID) {
            return $this->pass();
        }

        $trustedLogins = SuspiciousLoginAttempt::trusted($attempt->history());

        if (!$trustedLogins->exists()) {
            return $this->pass();
        }

        if ($trustedLogins->filter('IPAddress', $attempt->IPAddress)->exists()) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'Login from a new IP address ({ip})',
            ['ip' => $attempt->IPAddress]
        ));
    }
}
