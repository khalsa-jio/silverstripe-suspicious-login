<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Admin\SuspiciousLoginAdmin;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\Tasks\PruneSuspiciousLoginAttemptsTask;
use SilverStripe\Dev\SapphireTest;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;

class CMSTest extends SapphireTest
{
    protected $usesDatabase = true;

    public function testMemberGetsLoginSecurityTabForPermittedUsers(): void
    {
        $member = Member::create(['Email' => 'member@example.com']);
        $member->write();

        $this->logInWithPermission('ADMIN');
        $fields = $member->getCMSFields();
        $this->assertNotNull($fields->dataFieldByName('AllowedLoginCountries'));
        $this->assertNotNull($fields->dataFieldByName('SuspiciousLoginAttempts'));

        $this->logInWithPermission('CMS_ACCESS_SecurityAdmin');
        $this->assertNull($member->getCMSFields()->dataFieldByName('AllowedLoginCountries'));
    }

    public function testAttemptsAreReadOnly(): void
    {
        $attempt = SuspiciousLoginAttempt::create(['Successful' => true]);
        $attempt->setReasonsList([['check' => 'x', 'score' => 10, 'reason' => 'Login from a new device']]);
        $attempt->write();

        $this->logInWithPermission(SuspiciousLoginAttempt::PERMISSION_VIEW);
        $this->assertTrue($attempt->canView());
        $this->assertFalse($attempt->canEdit());
        $this->assertFalse($attempt->canDelete());
        $this->assertTrue($attempt->getCMSFields()->dataFieldByName('ReasonsSummary')->isReadonly());
        $this->assertStringContainsString('+10 Login from a new device', $attempt->getReasonsSummary());
        $this->assertTrue(SuspiciousLoginAdmin::singleton()->canView());

        $this->logInWithPermission('CMS_ACCESS_CMSMain');
        $this->assertFalse($attempt->canView());
    }

    public function testPrune(): void
    {
        DBDatetime::set_mock_now('2026-06-01 12:00:00');
        $old = SuspiciousLoginAttempt::create(['Created' => '2025-01-01 00:00:00']);
        $old->write();
        $recent = SuspiciousLoginAttempt::create(['Created' => '2026-05-01 00:00:00']);
        $recent->write();

        $this->assertSame(1, SuspiciousLoginAttempt::pruneOlderThanDays(365));
        $this->assertNull(SuspiciousLoginAttempt::get()->byID($old->ID));
        $this->assertNotNull(SuspiciousLoginAttempt::get()->byID($recent->ID));
        $this->assertSame('tasks:suspicious-login-prune', PruneSuspiciousLoginAttemptsTask::getName());
        DBDatetime::clear_mock_now();
    }
}
