<?php

namespace KhalsaJio\SuspiciousLogin\IpReputation;

interface IpReputationDriver
{
    public function check(string $ip): IpReputation;
}
