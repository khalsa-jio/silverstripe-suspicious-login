<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

/**
 * Flags a login from an IP address that recently failed to log in to many different accounts.
 */
class CredentialStuffingCheck extends Check
{
    protected int $score = 40;

    protected int $threshold = 5;

    protected int $minutes = 60;

    public function threshold(int $accounts): static
    {
        $this->threshold = $accounts;

        return $this;
    }

    public function withinMinutes(int $minutes): static
    {
        $this->minutes = $minutes;

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->IPAddress) {
            return $this->pass();
        }

        $since = $attempt->getCreatedTimestamp() - $this->minutes * 60;

        $failures = SuspiciousLoginAttempt::get()->filter([
            'Successful' => false,
            'IPAddress' => $attempt->IPAddress,
            'Identifier:not' => null,
        ]);

        $identifiers = SuspiciousLoginAttempt::since($failures, $since)->column('Identifier');
        $accounts = count(array_unique(array_map('mb_strtolower', $identifiers)));

        if ($accounts < $this->threshold) {
            return $this->pass();
        }

        return $this->flag(_t(
            __CLASS__ . '.REASON',
            'This IP address failed to log in to {count} accounts in the last {minutes} minutes',
            ['count' => $accounts, 'minutes' => $this->minutes]
        ));
    }
}
