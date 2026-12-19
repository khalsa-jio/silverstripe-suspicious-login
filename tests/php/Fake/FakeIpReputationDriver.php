<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\IpReputation\IpReputation;
use KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver;
use SilverStripe\Dev\TestOnly;

class FakeIpReputationDriver implements IpReputationDriver, TestOnly
{
    /** @var array<string, IpReputation> */
    public static array $reputations = [];

    public function check(string $ip): IpReputation
    {
        return static::$reputations[$ip] ?? new IpReputation();
    }
}
