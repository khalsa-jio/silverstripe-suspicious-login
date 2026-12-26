<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use SilverStripe\Core\Environment;

/**
 * Looks up IP addresses with the IP2Location.io API. Works without a key (1,000 lookups a day).
 * Set IP2LOCATION_IO_API_KEY in your environment to use your own key.
 */
class Ip2locationIoDriver implements GeolocationDriver
{
    public ?ClientInterface $httpClient = null;

    public function __construct(
        protected ?string $key = null,
    ) {
        $this->key ??= Environment::getEnv('IP2LOCATION_IO_API_KEY') ?: null;
    }

    public function setHttpClient(ClientInterface $client): static
    {
        $this->httpClient = $client;

        return $this;
    }

    public function locate(string $ip): ?Location
    {
        $headers = ['Accept' => 'application/json'];
        if ($this->key) {
            $headers['Authorization'] = 'Bearer ' . $this->key;
        }

        try {
            $response = $this->client()->request('GET', 'https://api.ip2location.io/', [
                'headers' => $headers,
                'query' => ['ip' => $ip],
                'timeout' => 2,
                'http_errors' => false,
            ]);
        } catch (GuzzleException) {
            return null;
        }

        if ($response->getStatusCode() !== 200) {
            return null;
        }

        $data = json_decode((string) $response->getBody(), true);

        if (!is_array($data) || isset($data['error']) || empty($data['country_code'])) {
            return null;
        }

        return new Location(
            countryCode: strtoupper($data['country_code']),
            city: ($data['city_name'] ?? null) ?: null,
            latitude: is_numeric($data['latitude'] ?? null) ? (float) $data['latitude'] : null,
            longitude: is_numeric($data['longitude'] ?? null) ? (float) $data['longitude'] : null,
        );
    }

    protected function client(): ClientInterface
    {
        return $this->httpClient ??= new Client();
    }
}
