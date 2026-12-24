<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Checks\CountryCheck;
use KhalsaJio\SuspiciousLogin\Checks\CredentialStuffingCheck;
use KhalsaJio\SuspiciousLogin\Checks\FailedAttemptsCheck;
use KhalsaJio\SuspiciousLogin\Checks\ImpossibleTravelCheck;
use KhalsaJio\SuspiciousLogin\Checks\IpReputationCheck;
use KhalsaJio\SuspiciousLogin\Checks\MultipleCountriesCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewCountryCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewDeviceCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewIpCheck;
use KhalsaJio\SuspiciousLogin\Checks\SuspiciousUserAgentCheck;
use KhalsaJio\SuspiciousLogin\Checks\UnusualTimeCheck;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\IpReputation\IpReputation;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use KhalsaJio\SuspiciousLogin\Tests\Fake\FakeIpReputationDriver;
use SilverStripe\Security\Member;

class ChecksTest extends SuspiciousLoginTestCase
{
    private function attempt(Member $member, array $fields = []): SuspiciousLoginAttempt
    {
        return SuspiciousLoginAttempt::create(array_merge([
            'MemberID' => $member->ID,
            'Successful' => true,
            'IPAddress' => '1.2.3.4',
            'UserAgent' => 'Mozilla/5.0',
            'DeviceFingerprint' => 'device-a',
            'Created' => '2026-06-01 12:00:00',
        ], $fields));
    }

    public function testNewDeviceCheck(): void
    {
        $member = $this->makeMember();
        $check = NewDeviceCheck::new();

        $this->assertFalse($check->evaluate($this->attempt($member))->suspicious, 'First login is not flagged');

        $this->previousLogin($member, ['DeviceFingerprint' => 'device-a']);
        $this->assertFalse($check->evaluate($this->attempt($member))->suspicious);

        $result = $check->evaluate($this->attempt($member, ['DeviceFingerprint' => 'device-b']));
        $this->assertTrue($result->suspicious);
        $this->assertSame(25, $result->score);
    }

    public function testBlockedLoginsDoNotMakeADeviceTrusted(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member, ['DeviceFingerprint' => 'device-a']);
        $this->previousLogin($member, ['DeviceFingerprint' => 'device-b', 'Blocked' => true]);
        $this->previousLogin($member, ['DeviceFingerprint' => 'device-c', 'Reported' => true]);

        $check = NewDeviceCheck::new();
        $this->assertTrue($check->evaluate($this->attempt($member, ['DeviceFingerprint' => 'device-b']))->suspicious);
        $this->assertTrue($check->evaluate($this->attempt($member, ['DeviceFingerprint' => 'device-c']))->suspicious);
    }

    public function testNewIpCheck(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member, ['IPAddress' => '1.2.3.4']);

        $this->assertFalse(NewIpCheck::new()->evaluate($this->attempt($member))->suspicious);
        $this->assertTrue(NewIpCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '5.6.7.8']))->suspicious);
    }

    public function testNewCountryCheck(): void
    {
        $member = $this->makeMember();
        $check = NewCountryCheck::new();

        $this->previousLogin($member, ['CountryCode' => 'NZ']);

        $this->assertFalse($check->evaluate($this->attempt($member, ['CountryCode' => 'NZ']))->suspicious);
        $this->assertFalse($check->evaluate($this->attempt($member))->suspicious, 'Unknown country passes');
        $this->assertTrue($check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious);
    }

    public function testNewCountryCheckSkipsCountriesAllowedForTheMember(): void
    {
        $member = $this->makeMember();
        $member->AllowedLoginCountries = 'nz, us';
        $member->write();
        $this->previousLogin($member, ['CountryCode' => 'NZ']);

        $this->assertFalse(NewCountryCheck::new()->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious);
        $this->assertTrue(NewCountryCheck::new()->evaluate($this->attempt($member, ['CountryCode' => 'FR']))->suspicious);
    }

    public function testCountryCheckWithExplicitLists(): void
    {
        $member = $this->makeMember();

        $check = CountryCheck::new()->onlyAllow(['nz', 'au']);
        $this->assertFalse($check->evaluate($this->attempt($member, ['CountryCode' => 'NZ']))->suspicious);
        $this->assertTrue($check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious);

        $check = CountryCheck::new()->block(['KP']);
        $this->assertTrue($check->evaluate($this->attempt($member, ['CountryCode' => 'KP']))->suspicious);
        $this->assertFalse($check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious);
    }

    public function testCountryCheckUsesMemberThenSiteAllowedCountries(): void
    {
        $member = $this->makeMember();
        $check = CountryCheck::new();

        $this->assertFalse(
            $check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious,
            'No allowed list means every country is allowed'
        );

        SuspiciousLogin::config()->set('allowed_countries', ['NZ']);
        $this->assertTrue($check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious);
        $this->assertFalse($check->evaluate($this->attempt($member, ['CountryCode' => 'NZ']))->suspicious);

        $member->AllowedLoginCountries = 'US';
        $member->write();
        $this->assertFalse(
            $check->evaluate($this->attempt($member, ['CountryCode' => 'US']))->suspicious,
            "The member's own list replaces the site list"
        );
        $this->assertTrue($check->evaluate($this->attempt($member, ['CountryCode' => 'NZ']))->suspicious);
    }

    public function testImpossibleTravelCheck(): void
    {
        $member = $this->makeMember();
        // Auckland, one hour ago
        $this->previousLogin($member, [
            'CountryCode' => 'NZ', 'City' => 'Auckland', 'HasCoordinates' => true,
            'Latitude' => -36.8485, 'Longitude' => 174.7633, 'Created' => '2026-06-01 11:00:00',
        ]);

        $london = $this->attempt($member)->setLocation(new Location('GB', 'London', 51.5072, -0.1276));
        $result = ImpossibleTravelCheck::new()->evaluate($london);
        $this->assertTrue($result->suspicious);
        $this->assertStringContainsString('Auckland', $result->reason);

        $wellington = $this->attempt($member)->setLocation(new Location('NZ', 'Wellington', -41.2866, 174.7756));
        $this->assertFalse(ImpossibleTravelCheck::new()->evaluate($wellington)->suspicious, '~480 km in an hour is possible');
    }

    public function testFailedAttemptsCheck(): void
    {
        $member = $this->makeMember();
        for ($i = 0; $i < 5; $i++) {
            $this->previousLogin($member, ['Successful' => false, 'Created' => '2026-06-01 11:55:00']);
        }

        $this->assertTrue(FailedAttemptsCheck::new()->evaluate($this->attempt($member))->suspicious);
        $this->assertFalse(FailedAttemptsCheck::new()->threshold(6)->evaluate($this->attempt($member))->suspicious);
        $this->assertFalse(FailedAttemptsCheck::new()->withinMinutes(2)->evaluate($this->attempt($member))->suspicious);
    }

    public function testCredentialStuffingCheck(): void
    {
        $member = $this->makeMember();
        foreach (['a', 'b', 'c', 'd', 'e', 'e'] as $name) {
            SuspiciousLoginAttempt::create([
                'Successful' => false,
                'IPAddress' => '9.9.9.9',
                'IdentifierHash' => $this->service()->hashIdentifier(strtoupper($name) . '@example.com'),
                'Created' => '2026-06-01 11:30:00',
            ])->write();
        }

        $this->assertTrue(CredentialStuffingCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '9.9.9.9']))->suspicious);
        $this->assertFalse(
            CredentialStuffingCheck::new()->threshold(6)->evaluate($this->attempt($member, ['IPAddress' => '9.9.9.9']))->suspicious,
            'Repeated identifiers count once'
        );
        $this->assertFalse(CredentialStuffingCheck::new()->evaluate($this->attempt($member))->suspicious);
    }

    public function testMultipleCountriesCheck(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member, ['CountryCode' => 'NZ', 'Created' => '2026-06-01 11:30:00']);

        $this->assertTrue(MultipleCountriesCheck::new()->evaluate($this->attempt($member, ['CountryCode' => 'AU']))->suspicious);
        $this->assertFalse(MultipleCountriesCheck::new()->evaluate($this->attempt($member, ['CountryCode' => 'NZ']))->suspicious);
        $this->assertFalse(MultipleCountriesCheck::new()->withinMinutes(10)->evaluate($this->attempt($member, ['CountryCode' => 'AU']))->suspicious);
    }

    public function testSuspiciousUserAgentCheck(): void
    {
        $member = $this->makeMember();
        $check = SuspiciousUserAgentCheck::new();

        $this->assertTrue($check->evaluate($this->attempt($member, ['UserAgent' => 'curl/8.0']))->suspicious);
        $this->assertTrue($check->evaluate($this->attempt($member, ['UserAgent' => '']))->suspicious);
        $this->assertFalse($check->evaluate($this->attempt($member, ['UserAgent' => 'Mozilla/5.0 Firefox/140.0']))->suspicious);
    }

    public function testUnusualTimeCheck(): void
    {
        $member = $this->makeMember();
        for ($i = 1; $i <= 10; $i++) {
            $this->previousLogin($member, ['Created' => sprintf('2026-05-%02d 09:00:00', $i)]);
        }
        $check = UnusualTimeCheck::new()->timezone(date_default_timezone_get());

        $this->assertFalse($check->evaluate($this->attempt($member, ['Created' => '2026-06-01 10:30:00']))->suspicious);
        $this->assertTrue($check->evaluate($this->attempt($member, ['Created' => '2026-06-01 03:00:00']))->suspicious);
        $this->assertFalse(
            UnusualTimeCheck::new()->minimumLogins(11)->evaluate($this->attempt($member, ['Created' => '2026-06-01 03:00:00']))->suspicious
        );
    }

    public function testIpReputationCheck(): void
    {
        $member = $this->makeMember();
        FakeIpReputationDriver::$reputations = [
            '8.8.4.4' => new IpReputation(isTor: true),
            '8.8.8.8' => new IpReputation(abuseScore: 80),
            '1.1.1.1' => new IpReputation(isVpn: true),
            '1.0.0.1' => new IpReputation(isVpn: null),
        ];

        $this->assertTrue(IpReputationCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '8.8.4.4']))->suspicious);
        $this->assertFalse(IpReputationCheck::new()->allowTor()->evaluate($this->attempt($member, ['IPAddress' => '8.8.4.4']))->suspicious);
        $this->assertTrue(IpReputationCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '8.8.8.8']))->suspicious);
        $this->assertFalse(IpReputationCheck::new()->minimumAbuseScore(90)->evaluate($this->attempt($member, ['IPAddress' => '8.8.8.8']))->suspicious);
        $this->assertTrue(IpReputationCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '1.1.1.1']))->suspicious);
        $this->assertFalse(IpReputationCheck::new()->allowVpn()->evaluate($this->attempt($member, ['IPAddress' => '1.1.1.1']))->suspicious);
        $this->assertFalse(IpReputationCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '1.0.0.1']))->suspicious, 'An unknown VPN flag is not flagged');
        $this->assertFalse(IpReputationCheck::new()->evaluate($this->attempt($member, ['IPAddress' => '10.0.0.1']))->suspicious, 'Private IPs are skipped');
    }
}
