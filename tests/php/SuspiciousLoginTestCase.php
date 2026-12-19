<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Fingerprinters\DeviceFingerprinter;
use KhalsaJio\SuspiciousLogin\Fingerprinters\UserAgentFingerprinter;
use KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver;
use KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use KhalsaJio\SuspiciousLogin\Tests\Fake\FakeGeolocationDriver;
use KhalsaJio\SuspiciousLogin\Tests\Fake\FakeIpReputationDriver;
use KhalsaJio\SuspiciousLogin\Tests\Fake\RecordingExtension;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\Session;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

abstract class SuspiciousLoginTestCase extends SapphireTest
{
    protected $usesDatabase = true;

    protected static $required_extensions = [
        SuspiciousLogin::class => [RecordingExtension::class],
    ];

    protected function setUp(): void
    {
        parent::setUp();

        Injector::inst()->registerService(new FakeGeolocationDriver(), GeolocationDriver::class);
        Injector::inst()->registerService(new FakeIpReputationDriver(), IpReputationDriver::class);
        Injector::inst()->registerService(new UserAgentFingerprinter(), DeviceFingerprinter::class);
        Injector::inst()->unregisterNamedObject(SuspiciousLogin::class);
        SuspiciousLogin::singleton()->Cache?->clear();

        FakeGeolocationDriver::$locations = [];
        FakeIpReputationDriver::$reputations = [];
        RecordingExtension::$calls = [];
        RecordingExtension::$presetClass = null;

        DBDatetime::set_mock_now('2026-06-01 12:00:00');
    }

    protected function tearDown(): void
    {
        DBDatetime::clear_mock_now();
        parent::tearDown();
    }

    protected function makeRequest(string $ip = '1.2.3.4', string $userAgent = 'Mozilla/5.0 (Macintosh) Firefox/140.0'): HTTPRequest
    {
        $request = new HTTPRequest('POST', 'Security/login/default/LoginForm');
        $request->setIP($ip);
        $request->addHeader('User-Agent', $userAgent);
        $request->setSession(new Session([]));

        return $request;
    }

    protected function makeMember(string $email = 'member@example.com'): Member
    {
        $member = Member::create(['FirstName' => 'Test', 'Email' => $email]);
        $member->write();

        return $member;
    }

    protected function previousLogin(Member $member, array $fields = []): SuspiciousLoginAttempt
    {
        $attempt = SuspiciousLoginAttempt::create(array_merge([
            'MemberID' => $member->ID,
            'Successful' => true,
            'IPAddress' => '1.2.3.4',
            'UserAgent' => 'Mozilla/5.0 (Macintosh) Firefox/139.0',
            'DeviceFingerprint' => (new UserAgentFingerprinter())->fingerprint($this->makeRequest()),
            'Created' => '2026-05-01 12:00:00',
        ], $fields));
        $attempt->write();

        return $attempt;
    }

    protected function service(): SuspiciousLogin
    {
        return SuspiciousLogin::singleton();
    }
}
