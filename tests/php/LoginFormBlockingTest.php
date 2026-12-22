<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use KhalsaJio\SuspiciousLogin\Tests\Fake\FailingActionPreset;
use KhalsaJio\SuspiciousLogin\Tests\Fake\TestPreset;
use PHPUnit\Framework\Attributes\DataProvider;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

class LoginFormBlockingTest extends FunctionalTest
{
    protected $usesDatabase = true;

    /** @return array<string, array{class-string}> */
    public static function provideBlockingPresets(): array
    {
        return [
            'block only' => [TestPreset::class],
            'an action before the block fails' => [FailingActionPreset::class],
        ];
    }

    #[DataProvider('provideBlockingPresets')]
    public function testSuspiciousLoginThroughTheFormIsBlocked(string $preset): void
    {
        SuspiciousLogin::config()->set('preset', $preset);

        $member = Member::create(['FirstName' => 'Test', 'Email' => 'member@example.com']);
        $member->write();
        $member->changePassword('correct-Horse-9');

        SuspiciousLoginAttempt::create([
            'MemberID' => $member->ID,
            'Successful' => true,
            'IPAddress' => '203.0.113.9',
            'DeviceFingerprint' => 'another-device',
        ])->write();

        $this->get(Security::login_url());
        $response = $this->submitForm('MemberLoginForm_LoginForm', null, [
            'Email' => 'member@example.com',
            'Password' => 'correct-Horse-9',
        ]);

        $this->assertStringContainsString('We blocked this login', $response->getBody());
        $this->assertEmpty($this->session()->get('loggedInAs'));
        $this->assertSame(1, $member->SuspiciousLoginAttempts()->filter('Blocked', true)->count());
    }

    public function testNormalLoginThroughTheFormSucceeds(): void
    {
        $member = Member::create(['FirstName' => 'Test', 'Email' => 'member@example.com']);
        $member->write();
        $member->changePassword('correct-Horse-9');

        $this->get(Security::login_url());
        $this->submitForm('MemberLoginForm_LoginForm', null, [
            'Email' => 'member@example.com',
            'Password' => 'correct-Horse-9',
        ]);

        $this->assertEquals($member->ID, $this->session()->get('loggedInAs'));
        $this->assertSame(1, $member->SuspiciousLoginAttempts()->filter('Successful', true)->count());
    }
}
