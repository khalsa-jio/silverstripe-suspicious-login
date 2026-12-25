<?php

namespace KhalsaJio\SuspiciousLogin\IpReputation;

readonly class IpReputation
{
    /**
     * @param ?int $abuseScore How likely the IP is abusive, from 0 to 100. Null when unknown.
     * @param bool $lookupFailed The driver couldn't reach its source. The result isn't cached.
     * @param ?bool $isVpn Whether the IP belongs to a VPN. Null when unknown.
     */
    public function __construct(
        public bool $isTor = false,
        public ?int $abuseScore = null,
        public bool $lookupFailed = false,
        public ?bool $isVpn = null,
    ) {
    }
}
