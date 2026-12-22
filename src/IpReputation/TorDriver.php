<?php

namespace KhalsaJio\SuspiciousLogin\IpReputation;

use GuzzleHttp\Client;
use GuzzleHttp\ClientInterface;
use GuzzleHttp\Exception\GuzzleException;
use Psr\SimpleCache\CacheInterface;
use SilverStripe\Core\Config\Configurable;

/**
 * Flags Tor exit nodes using the Tor Project's bulk exit list, cached for an hour.
 */
class TorDriver implements IpReputationDriver
{
    use Configurable;

    private static string $exit_node_list_url = 'https://check.torproject.org/torbulkexitlist';

    private static int $list_cache_ttl = 3600;

    public ?CacheInterface $cache = null;

    public ?ClientInterface $httpClient = null;

    /** @var ?array<string, int> */
    protected ?array $exitNodes = null;

    public function setCache(CacheInterface $cache): static
    {
        $this->cache = $cache;

        return $this;
    }

    public function setHttpClient(ClientInterface $client): static
    {
        $this->httpClient = $client;

        return $this;
    }

    public function check(string $ip): IpReputation
    {
        $exitNodes = $this->exitNodes();

        if ($exitNodes === null) {
            return new IpReputation(lookupFailed: true);
        }

        return new IpReputation(isTor: isset($exitNodes[$ip]));
    }

    /** @return ?array<string, int> Null when the list can't be fetched */
    protected function exitNodes(): ?array
    {
        if ($this->exitNodes !== null) {
            return $this->exitNodes;
        }

        $key = 'torExitNodes';

        if ($this->cache && is_array($cached = $this->cache->get($key))) {
            return $this->exitNodes = $cached;
        }

        try {
            $response = ($this->httpClient ??= new Client())->request(
                'GET',
                static::config()->get('exit_node_list_url'),
                ['timeout' => 5, 'http_errors' => false]
            );
        } catch (GuzzleException) {
            return null;
        }

        if ($response->getStatusCode() !== 200) {
            return null;
        }

        $nodes = array_flip(array_filter(preg_split('/\R/', trim((string) $response->getBody())) ?: []));

        $this->cache?->set($key, $nodes, static::config()->get('list_cache_ttl'));

        return $this->exitNodes = $nodes;
    }
}
