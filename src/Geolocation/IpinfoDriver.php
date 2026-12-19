<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use SilverStripe\Core\Environment;

/**
 * Looks up IP addresses with ipinfo.io. Works without a token within ipinfo's free limits.
 * Set IPINFO_TOKEN in your environment to use your own account.
 */
class IpinfoDriver implements GeolocationDriver
{
    public ?ClientInterface $httpClient = null;

    public function __construct(
        protected ?string $token = null,
    ) {
        $this->token ??= Environment::getEnv('IPINFO_TOKEN') ?: null;
    }

    public function setHttpClient(ClientInterface $client): static
    {
        $this->httpClient = $client;

        return $this;
    }

    public function locate(string $ip): ?Location
    {
        $headers = ['Accept' => 'application/json'];
        if ($this->token) {
            $headers['Authorization'] = 'Bearer ' . $this->token;
        }

        try {
            $response = $this->client()->request('GET', 'https://ipinfo.io/' . rawurlencode($ip) . '/json', [
                'headers' => $headers,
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

        if (!is_array($data) || empty($data['country'])) {
            return null;
        }

        [$latitude, $longitude] = array_pad(explode(',', (string) ($data['loc'] ?? '')), 2, null);

        return new Location(
            countryCode: strtoupper($data['country']),
            city: $data['city'] ?? null,
            latitude: is_numeric($latitude) ? (float) $latitude : null,
            longitude: is_numeric($longitude) ? (float) $longitude : null,
        );
    }

    protected function client(): ClientInterface
    {
        return $this->httpClient ??= new Client();
    }
}
