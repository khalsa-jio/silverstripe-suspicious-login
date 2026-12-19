<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use SilverStripe\Core\Environment;
use SilverStripe\Control\HTTPRequest;
use KhalsaJio\SuspiciousLogin\Enums\RiskLevel;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\Presets\DefaultPreset;
use KhalsaJio\SuspiciousLogin\Presets\MonitorOnlyPreset;
use KhalsaJio\SuspiciousLogin\Presets\NonePreset;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use KhalsaJio\SuspiciousLogin\Tests\Fake\FakeGeolocationDriver;
use KhalsaJio\SuspiciousLogin\Tests\Fake\RecordingExtension;
use KhalsaJio\SuspiciousLogin\Tests\Fake\TestPreset;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Security\IdentityStore;
use SilverStripe\Security\Member;
use SilverStripe\Security\MemberAuthenticator\MemberAuthenticator;
use SilverStripe\Security\Security;

class LoginFlowTest extends SuspiciousLoginTestCase
{
    public function testRealLoginIsRecordedAndScored(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member, ['CountryCode' => 'BE']);
        FakeGeolocationDriver::$locations['5.6.7.8'] = new Location('US', 'New York', 40.7128, -74.0060);
        SuspiciousLogin::config()->set('preset', MonitorOnlyPreset::class);

        $request = $this->makeRequest('5.6.7.8', 'Mozilla/5.0 (Windows) Chrome/140.0');
        Injector::inst()->registerService($request, HTTPRequest::class);
        Injector::inst()->get(IdentityStore::class)->logIn($member, false, $request);

        $attempt = SuspiciousLoginAttempt::get()->filter('MemberID', $member->ID)->first();

        // New device 25 + new IP 10 + new country 30
        $this->assertSame(65, (int) $attempt->RiskScore);
        $this->assertSame(RiskLevel::Medium, $attempt->getRiskLevelEnum());
        $this->assertSame('US', $attempt->CountryCode);
        $this->assertCount(3, $attempt->getReasonsList());
        $this->assertSame(['recorded', 'detected'], RecordingExtension::$calls);
    }

    public function testFailedLoginsAreRecorded(): void
    {
        $member = $this->makeMember();
        $member->changePassword('correct-Horse-9');
        $authenticator = new MemberAuthenticator();

        $authenticator->authenticate(['Email' => $member->Email, 'Password' => 'wrong'], $this->makeRequest());
        $authenticator->authenticate(['Email' => 'nobody@example.com', 'Password' => 'wrong'], $this->makeRequest());

        $failures = SuspiciousLoginAttempt::get()->filter('Successful', false);
        $this->assertSame(2, $failures->count());
        $service = $this->service();
        $this->assertSame($member->ID, (int) $failures->filter('IdentifierHash', $service->hashIdentifier($member->Email))->first()->MemberID);
        $this->assertSame(0, (int) $failures->filter('IdentifierHash', $service->hashIdentifier('nobody@example.com'))->first()->MemberID);
    }

    public function testTypedIdentifierIsNeverStoredInPlainText(): void
    {
        $this->service()->recordFailedLogin(null, 'MySecretPassword1', $this->makeRequest());

        $attempt = SuspiciousLoginAttempt::get()->filter('Successful', false)->first();
        $this->assertSame(64, strlen((string) $attempt->IdentifierHash));
        $this->assertStringNotContainsString('MySecretPassword1', json_encode($attempt->toMap()));
        $this->assertSame(
            $this->service()->hashIdentifier(' mysecretpassword1 '),
            $attempt->IdentifierHash,
            'Hashes ignore case and surrounding spaces'
        );
    }

    public function testIdentifierHashUsesTheKeyFromTheEnvironment(): void
    {
        $unkeyed = $this->service()->hashIdentifier('someone@example.com');
        Environment::setEnv('SUSPICIOUS_LOGIN_HASH_KEY', 'test-key');

        try {
            $this->assertNotSame($unkeyed, $this->service()->hashIdentifier('someone@example.com'));
        } finally {
            Environment::setEnv('SUSPICIOUS_LOGIN_HASH_KEY', '');
        }
    }

    public function testCoordinatesAreStoredAtCityPrecision(): void
    {
        $attempt = SuspiciousLoginAttempt::create();
        $attempt->setLocation(new Location('NZ', 'Auckland', -36.8484597, 174.7633315));
        $attempt->write();

        $stored = SuspiciousLoginAttempt::get()->byID($attempt->ID);
        $this->assertEqualsWithDelta(-36.85, (float) $stored->Latitude, 0.00001);
        $this->assertEqualsWithDelta(174.76, (float) $stored->Longitude, 0.00001);
    }

    public function testAFailedLoginAuthenticatedTwiceInOneRequestIsRecordedOnce(): void
    {
        // silverstripe/mfa calls checkLogin() twice for a failed login
        $member = $this->makeMember();
        $member->changePassword('correct-Horse-9');
        $authenticator = new MemberAuthenticator();
        $request = $this->makeRequest();

        $authenticator->authenticate(['Email' => $member->Email, 'Password' => 'wrong'], $request);
        $authenticator->authenticate(['Email' => $member->Email, 'Password' => 'wrong'], $request);
        $this->assertSame(1, $member->SuspiciousLoginAttempts()->count());

        $authenticator->authenticate(['Email' => $member->Email, 'Password' => 'wrong'], $this->makeRequest());
        $this->assertSame(2, $member->SuspiciousLoginAttempts()->count(), 'A new request is a new attempt');
    }

    public function testDisabledModuleRecordsNothing(): void
    {
        SuspiciousLogin::config()->set('enabled', false);
        $member = $this->makeMember();

        Injector::inst()->get(IdentityStore::class)->logIn($member, false, $this->makeRequest());

        $this->assertSame(0, $member->SuspiciousLoginAttempts()->count());
    }

    public function testScoreIsCappedAt100(): void
    {
        $member = $this->makeMember();
        for ($i = 0; $i < 5; $i++) {
            $this->previousLogin($member, ['Successful' => false, 'Created' => '2026-06-01 11:59:00', 'IPAddress' => '5.6.7.8']);
        }
        $this->previousLogin($member, ['CountryCode' => 'NZ', 'HasCoordinates' => true, 'Latitude' => -36.8, 'Longitude' => 174.7, 'Created' => '2026-06-01 11:30:00']);
        FakeGeolocationDriver::$locations['5.6.7.8'] = new Location('GB', 'London', 51.5, -0.12);
        SuspiciousLogin::config()->set('preset', MonitorOnlyPreset::class);

        $attempt = $this->service()->recordSuccessfulLogin($member, $this->makeRequest('5.6.7.8', 'curl/8'));

        $this->assertSame(100, (int) $attempt->RiskScore);
        $this->assertSame(RiskLevel::High, $attempt->getRiskLevelEnum());
    }

    public function testNonePresetRecordsWithoutAssessing(): void
    {
        $member = $this->makeMember();
        SuspiciousLogin::config()->set('preset', NonePreset::class);
        FakeGeolocationDriver::$locations['5.6.7.8'] = new Location('US');

        $attempt = $this->service()->recordSuccessfulLogin($member, $this->makeRequest('5.6.7.8', 'curl/8'));

        $this->assertTrue($attempt->isInDB());
        $this->assertFalse($attempt->isAssessed());
        $this->assertNull($attempt->CountryCode, 'Location is not looked up');
        $this->assertSame(['recorded'], RecordingExtension::$calls);
    }

    public function testPresetCanBeChosenPerLogin(): void
    {
        $member = $this->makeMember();
        RecordingExtension::$presetClass = NonePreset::class;

        $attempt = $this->service()->recordSuccessfulLogin($member, $this->makeRequest('1.2.3.4', 'curl/8'));

        $this->assertFalse($attempt->isAssessed());
    }

    public function testAssessLoginDoesNotSave(): void
    {
        $member = $this->makeMember();
        $attempt = $this->service()->assessLogin($member, $this->makeRequest('1.2.3.4', 'curl/8'));

        $this->assertFalse($attempt->isInDB());
        $this->assertSame(20, (int) $attempt->RiskScore);
        $this->assertSame([], RecordingExtension::$calls);
    }

    public function testDefaultPresetEmailsTheMemberWithAReportLink(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member, ['CountryCode' => 'BE']);
        FakeGeolocationDriver::$locations['5.6.7.8'] = new Location('US', 'New York');
        SuspiciousLogin::config()->set('preset', DefaultPreset::class);
        SuspiciousLogin::config()->set('queue_emails', false);

        $attempt = $this->service()->recordSuccessfulLogin($member, $this->makeRequest('5.6.7.8', 'Mozilla/5.0 (Windows) Chrome/140.0'));

        $this->assertEmailSent($member->Email, null, '/Suspicious login/');
        $email = $this->findEmail($member->Email);
        $this->assertStringContainsString('suspicious-login/report/' . $attempt->ID . '/', $email['Content']);
        $this->assertStringContainsString('Login from a new country (US)', $email['Content']);
        $this->assertNotEmpty(SuspiciousLoginAttempt::get()->byID($attempt->ID)->ReportTokenHash);
    }

    public function testBlockLoginActionLogsOutAndRedirects(): void
    {
        $member = $this->makeMember();
        $this->previousLogin($member);
        SuspiciousLogin::config()->set('preset', TestPreset::class);

        $request = $this->makeRequest('5.6.7.8', 'Mozilla/5.0 (Windows) Chrome/140.0');
        Injector::inst()->registerService($request, HTTPRequest::class);

        try {
            Injector::inst()->get(IdentityStore::class)->logIn($member, false, $request);
            $this->fail('The login should have been blocked');
        } catch (HTTPResponse_Exception $e) {
            $this->assertSame(302, $e->getResponse()->getStatusCode());
        }

        $this->assertNull(Security::getCurrentUser());
        $attempt = SuspiciousLoginAttempt::get()->filter(['MemberID' => $member->ID, 'Blocked' => true])->first();
        $this->assertNotNull($attempt);
        $this->assertContains('blocked', RecordingExtension::$calls);
    }

    public function testRecordingErrorsDoNotBreakLogin(): void
    {
        $member = $this->makeMember();
        SuspiciousLogin::config()->set('preset', 'Not\\A\\Preset');

        Injector::inst()->get(IdentityStore::class)->logIn($member, false, $this->makeRequest());

        $this->assertSame($member->ID, Security::getCurrentUser()?->ID);
    }

    public function testMemberAllowedCountriesAreNormalised(): void
    {
        $member = $this->makeMember();
        $member->AllowedLoginCountries = 'nz au, NZ;us  invalid';
        $member->write();

        $this->assertSame('NZ, AU, US', Member::get()->byID($member->ID)->AllowedLoginCountries);
        $this->assertSame(['NZ', 'AU', 'US'], $this->service()->allowedCountriesFor($member));
    }
}
