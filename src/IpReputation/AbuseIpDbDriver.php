<?php

namespace KhalsaJio\SuspiciousLogin\IpReputation;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use KhalsaJio\SuspiciousLogin\Exceptions\InvalidDriverConfig;
use SilverStripe\Core\Environment;

/**
 * Checks IP addresses against AbuseIPDB. Set ABUSEIPDB_KEY in your environment.
 */
class AbuseIpDbDriver implements IpReputationDriver
{
    public ?ClientInterface $httpClient = null;

    public function __construct(
        protected ?string $key = null,
    ) {
        $this->key ??= Environment::getEnv('ABUSEIPDB_KEY') ?: null;

        if (!$this->key) {
            throw InvalidDriverConfig::missingAbuseIpDbKey();
        }
    }

    public function setHttpClient(ClientInterface $client): static
    {
        $this->httpClient = $client;

        return $this;
    }

    public function check(string $ip): IpReputation
    {
        try {
            $response = ($this->httpClient ??= new Client())->request('GET', 'https://api.abuseipdb.com/api/v2/check', [
                'headers' => ['Key' => $this->key, 'Accept' => 'application/json'],
                'query' => ['ipAddress' => $ip, 'maxAgeInDays' => 90],
                'timeout' => 2,
                'http_errors' => false,
            ]);
        } catch (GuzzleException) {
            return new IpReputation(lookupFailed: true);
        }

        if ($response->getStatusCode() !== 200) {
            return new IpReputation(lookupFailed: true);
        }

        $data = json_decode((string) $response->getBody(), true)['data'] ?? [];

        return new IpReputation(
            isTor: (bool) ($data['isTor'] ?? false),
            abuseScore: isset($data['abuseConfidenceScore']) ? (int) $data['abuseConfidenceScore'] : null,
        );
    }
}
