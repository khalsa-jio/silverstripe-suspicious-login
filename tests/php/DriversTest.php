<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use GuzzleHttp\Client;
use GuzzleHttp\Handler\MockHandler;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\Response;
use KhalsaJio\SuspiciousLogin\Fingerprinters\UserAgentFingerprinter;
use KhalsaJio\SuspiciousLogin\Geolocation\CloudflareDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\IpinfoDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\IpReputation\AbuseIpDbDriver;
use KhalsaJio\SuspiciousLogin\IpReputation\TorDriver;
use KhalsaJio\SuspiciousLogin\IpReputation\VpnDetectionDriver;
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

    public function testVpnDetectionDriver(): void
    {
        $driver = (new VpnDetectionDriver('key'))->setHttpClient($this->client(
            new Response(200, [], json_encode(['ip' => '1.2.3.4', 'is_vpn' => true, 'is_tor' => false])),
            new Response(200, [], json_encode(['ip' => '1.2.3.4', 'is_vpn' => false, 'is_tor' => true])),
            new Response(200, [], json_encode(['ip' => '1.2.3.4', 'is_tor' => false])),
            new Response(429, [], json_encode(['error' => 'quota spent'])),
        ));

        $vpn = $driver->check('1.2.3.4');
        $this->assertTrue($vpn->isVpn);
        $this->assertFalse($vpn->isTor);

        $tor = $driver->check('1.2.3.4');
        $this->assertFalse($tor->isVpn);
        $this->assertTrue($tor->isTor);

        $unknown = $driver->check('1.2.3.4');
        $this->assertNull($unknown->isVpn, 'A missing VPN flag is unknown, not clean');
        $this->assertFalse($unknown->lookupFailed);

        $this->assertTrue($driver->check('1.2.3.4')->lookupFailed);
    }

    public function testVpnFlagIsCached(): void
    {
        $service = SuspiciousLogin::create();
        $service->Cache->clear();
        $service->IpReputationDriver = (new VpnDetectionDriver('key'))->setHttpClient($this->client(
            new Response(200, [], json_encode(['is_vpn' => true, 'is_tor' => false])),
        ));

        $this->assertTrue($service->ipReputation('1.2.3.4')->isVpn);
        $this->assertTrue($service->ipReputation('1.2.3.4')->isVpn, 'A result is cached');

        $service->Cache->set('reputation' . md5('1.2.3.4'), ['isTor' => true, 'abuseScore' => null]);
        $this->assertNull($service->ipReputation('1.2.3.4')->isVpn, 'A result cached before the VPN flag existed');
        $service->Cache->clear();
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
