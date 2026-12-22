<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Tests\Fake\InvalidMemberExtension;
use SilverStripe\View\Requirements;
use KhalsaJio\SuspiciousLogin\Control\ReportLoginController;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Dev\FunctionalTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\RememberLoginHash;

class ReportLoginControllerTest extends FunctionalTest
{
    protected $usesDatabase = true;

    private function setUpAttempt(): array
    {
        $member = Member::create(['FirstName' => 'Test', 'Email' => 'member@example.com']);
        $member->write();

        $attempt = SuspiciousLoginAttempt::create(['MemberID' => $member->ID, 'Successful' => true]);
        $attempt->write();

        $link = SuspiciousLogin::singleton()->createReportLink($attempt);

        return [$member, $attempt, parse_url($link, PHP_URL_PATH)];
    }

    public function testGetShowsConfirmationWithoutChangingAnything(): void
    {
        [$member, $attempt, $path] = $this->setUpAttempt();

        $response = $this->get($path);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('<form id="ReportLoginForm" method="post"', $response->getBody());
        $this->assertFalse((bool) SuspiciousLoginAttempt::get()->byID($attempt->ID)->Reported);
        $this->assertFalse(Member::get()->byID($member->ID)->isLockedOut());
    }

    public function testConfirmationPageLoadsItsStylesheet(): void
    {
        [, , $path] = $this->setUpAttempt();

        $body = $this->get($path)->getBody();
        $this->assertStringContainsString('client/css/report.css', $body);
        $this->assertStringNotContainsString('<style>', $body);

        ReportLoginController::config()->set('stylesheet', '');
        Requirements::clear();
        $this->assertStringNotContainsString('report.css', $this->get($path)->getBody());
    }

    public function testPostLocksAccountAndSendsReset(): void
    {
        [$member, $attempt, $path] = $this->setUpAttempt();
        RememberLoginHash::generate($member);

        $this->get($path . '/');
        $response = $this->submitForm('ReportLoginForm', null, []);

        $this->assertSame(200, $response->getStatusCode());
        $this->assertStringContainsString('Your account is locked', $response->getBody());
        $attempt = SuspiciousLoginAttempt::get()->byID($attempt->ID);
        $this->assertTrue((bool) $attempt->Reported);
        $this->assertNull($attempt->ReportTokenHash);
        $this->assertTrue(Member::get()->byID($member->ID)->isLockedOut());
        $this->assertSame(0, RememberLoginHash::get()->filter('MemberID', $member->ID)->count());
        $this->assertEmailSent($member->Email, null, '/password reset/');

        $this->assertStringContainsString('invalid', $this->get($path)->getBody(), 'The link works once');
    }

    public function testWrongTokenAndExpiredLinksAreRejected(): void
    {
        [, $attempt, $path] = $this->setUpAttempt();

        $this->assertStringContainsString('invalid', $this->get(preg_replace('#/[a-f0-9]+$#', '/' . str_repeat('0', 64), $path))->getBody());

        DBDatetime::set_mock_now(DBDatetime::now()->getTimestamp() + 8 * 86400);
        $this->assertStringContainsString('invalid', $this->get($path)->getBody());
        DBDatetime::clear_mock_now();
    }

    public function testInvalidMemberDataDoesNotPreventTheLock(): void
    {
        [$member, $attempt, $path] = $this->setUpAttempt();
        Member::add_extension(InvalidMemberExtension::class);

        try {
            $this->get($path);
            $response = $this->submitForm('ReportLoginForm', null, []);
        } finally {
            Member::remove_extension(InvalidMemberExtension::class);
        }

        $this->assertSame(200, $response->getStatusCode());
        $this->assertTrue(Member::get()->byID($member->ID)->isLockedOut());
        $this->assertTrue((bool) SuspiciousLoginAttempt::get()->byID($attempt->ID)->Reported);
    }
}
