<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

/**
 * Uses the configured IP reputation driver to flag Tor exit nodes and IPs reported for abuse.
 */
class IpReputationCheck extends Check
{
    protected int $score = 50;

    protected int $minimumAbuseScore = 50;

    protected bool $flagTor = true;

    public function minimumAbuseScore(int $abuseScore): static
    {
        $this->minimumAbuseScore = $abuseScore;

        return $this;
    }

    public function allowTor(): static
    {
        $this->flagTor = false;

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->IPAddress) {
            return $this->pass();
        }

        $reputation = SuspiciousLogin::singleton()->ipReputation($attempt->IPAddress);

        if ($this->flagTor && $reputation->isTor) {
            return $this->flag(_t(__CLASS__ . '.TOR', 'Login from a Tor exit node'));
        }

        if (($reputation->abuseScore ?? 0) >= $this->minimumAbuseScore) {
            return $this->flag(_t(
                __CLASS__ . '.ABUSE',
                'Login from an IP address reported for abuse (score {score})',
                ['score' => $reputation->abuseScore]
            ));
        }

        return $this->pass();
    }
}
