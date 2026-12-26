<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use KhalsaJio\SuspiciousLogin\Fingerprinters\UserAgentFingerprinter;
use KhalsaJio\SuspiciousLogin\Geolocation\CloudflareDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\Ip2locationIoDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\IpinfoDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\IpReputation\AbuseIpDbDriver;
use KhalsaJio\SuspiciousLogin\IpReputation\TorDriver;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;

class DriversTest extends SapphireTest
{
    private function client(Response ...$responses): Client
    {
        return new Client(['handler' => HandlerStack::create(new MockHandler($responses))]);
    }

    public function testIpinfoDriver(): void
    {
        $driver = (new IpinfoDriver())->setHttpClient($this->client(
            new Response(200, [], json_encode(['country' => 'NZ', 'city' => 'Auckland', 'loc' => '-36.8485,174.7633'])),
            new Response(429),
        ));

        $location = $driver->locate('1.2.3.4');
        $this->assertSame('NZ', $location->countryCode);
        $this->assertSame('Auckland', $location->city);
        $this->assertEqualsWithDelta(-36.8485, $location->latitude, 0.0001);

        $this->assertNull($driver->locate('1.2.3.4'), 'Rate limited responses return null');
    }

    public function testIp2locationIoDriver(): void
    {
        $driver = (new Ip2locationIoDriver())->setHttpClient($this->client(
            new Response(200, [], json_encode([
                'ip' => '1.2.3.4',
                'country_code' => 'NZ',
                'city_name' => 'Auckland',
                'latitude' => -36.8485,
                'longitude' => 174.7633,
            ])),
            new Response(200, [], json_encode(['ip' => '127.0.0.1', 'country_code' => null, 'city_name' => null])),
            new Response(401, [], json_encode(['error' => ['error_code' => 10001, 'error_message' => 'Invalid API key.']])),
            new Response(429, [], json_encode(['error' => ['error_code' => 10007, 'error_message' => 'Limit exceeded.']])),
        ));

        $location = $driver->locate('1.2.3.4');
        $this->assertSame('NZ', $location->countryCode);
        $this->assertSame('Auckland', $location->city);
        $this->assertEqualsWithDelta(-36.8485, $location->latitude, 0.0001);
        $this->assertEqualsWithDelta(174.7633, $location->longitude, 0.0001);

        $this->assertNull($driver->locate('127.0.0.1'), 'An answer without a country returns null');
        $this->assertNull($driver->locate('1.2.3.4'), 'An invalid key returns null');
        $this->assertNull($driver->locate('1.2.3.4'), 'Rate limited responses return null');
    }

    public function testCloudflareDriver(): void
    {
        $request = new HTTPRequest('GET', '/');
        $request->addHeader('CF-IPCountry', 'nz');
        $request->addHeader('CF-IPCity', 'Auckland');
        Injector::inst()->registerService($request, HTTPRequest::class);

        $location = (new CloudflareDriver())->locate('1.2.3.4');
        $this->assertSame('NZ', $location->countryCode);
        $this->assertFalse($location->hasCoordinates());

        $request->addHeader('CF-IPCountry', 'XX');
        $this->assertNull((new CloudflareDriver())->locate('1.2.3.4'));
    }

    public function testTorDriver(): void
    {
        $driver = (new TorDriver())->setHttpClient($this->client(new Response(200, [], "1.1.1.1\n2.2.2.2\n")));

        $this->assertTrue($driver->check('2.2.2.2')->isTor);
        $this->assertFalse($driver->check('3.3.3.3')->isTor);
    }

    public function testAbuseIpDbDriver(): void
    {
        $driver = (new AbuseIpDbDriver('key'))->setHttpClient($this->client(
            new Response(200, [], json_encode(['data' => ['isTor' => false, 'abuseConfidenceScore' => 87]]))
        ));

        $this->assertSame(87, $driver->check('1.2.3.4')->abuseScore);
    }

    public function testDistance(): void
    {
        $auckland = new Location('NZ', 'Auckland', -36.8485, 174.7633);
        $wellington = new Location('NZ', 'Wellington', -41.2866, 174.7756);

        $this->assertEqualsWithDelta(493, $auckland->distanceInKilometersTo($wellington), 5);
    }

    public function testUserAgentFingerprintIgnoresVersions(): void
    {
        $fingerprinter = new UserAgentFingerprinter();
        $a = new HTTPRequest('GET', '/');
        $a->addHeader('User-Agent', 'Mozilla/5.0 Firefox/139.0.1');
        $b = new HTTPRequest('GET', '/');
        $b->addHeader('User-Agent', 'Mozilla/5.0 Firefox/140.0');

        $this->assertSame($fingerprinter->fingerprint($a), $fingerprinter->fingerprint($b));
    }

    public function testFailedReputationLookupsAreNotCached(): void
    {
        $service = SuspiciousLogin::create();
        $service->Cache->clear();
        $service->IpReputationDriver = (new AbuseIpDbDriver('key'))->setHttpClient($this->client(
            new Response(429),
            new Response(200, [], json_encode(['data' => ['abuseConfidenceScore' => 87]])),
        ));

        $this->assertNull($service->ipReputation('1.2.3.4')->abuseScore);
        $this->assertSame(87, $service->ipReputation('1.2.3.4')->abuseScore, 'The next lookup asks again');
        $this->assertSame(87, $service->ipReputation('1.2.3.4')->abuseScore, 'A result is cached');
        $service->Cache->clear();
    }

    public function testTorDriverReportsAFailedDownload(): void
    {
        $driver = (new TorDriver())->setHttpClient($this->client(
            new Response(503),
            new Response(200, [], "2.2.2.2\n"),
        ));

        $this->assertTrue($driver->check('2.2.2.2')->lookupFailed);
        $this->assertTrue($driver->check('2.2.2.2')->isTor);
    }
}
