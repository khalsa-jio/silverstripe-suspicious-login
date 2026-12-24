<?php

namespace KhalsaJio\SuspiciousLogin\IpReputation;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use SilverStripe\Core\Environment;

/**
 * Checks IP addresses for VPNs and Tor with VPNDetection.
 * Set VPNDETECTION_API_KEY in your environment for the VPN flag.
 */
class VpnDetectionDriver implements IpReputationDriver
{
    public ?ClientInterface $httpClient = null;

    public function __construct(
        protected ?string $key = null,
    ) {
        $this->key ??= Environment::getEnv('VPNDETECTION_API_KEY') ?: null;
    }

    public function setHttpClient(ClientInterface $client): static
    {
        $this->httpClient = $client;

        return $this;
    }

    public function check(string $ip): IpReputation
    {
        try {
            $url = 'https://api.vpndetection.io/' . rawurlencode($ip);
            $response = ($this->httpClient ??= new Client())->request('GET', $url, [
                'headers' => array_filter(['X-Api-Key' => $this->key, 'Accept' => 'application/json']),
                'timeout' => 2,
                'http_errors' => false,
            ]);
        } catch (GuzzleException) {
            return new IpReputation(lookupFailed: true);
        }

        $data = json_decode((string) $response->getBody(), true);

        if ($response->getStatusCode() !== 200 || !is_array($data)) {
            return new IpReputation(lookupFailed: true);
        }

        return new IpReputation(
            isTor: (bool) ($data['is_tor'] ?? false),
            isVpn: isset($data['is_vpn']) ? (bool) $data['is_vpn'] : null,
        );
    }
}
