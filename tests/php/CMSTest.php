<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use SilverStripe\Core\Validation\ValidationException;
use PHPUnit\Framework\Attributes\DataProvider;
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

    public function testViewPermissionShowsAllowedCountriesReadOnly(): void
    {
        $member = Member::create(['Email' => 'member@example.com']);
        $member->write();

        $this->logInWithPermission(SuspiciousLoginAttempt::PERMISSION_VIEW);
        $fields = $member->getCMSFields();
        $this->assertTrue($fields->dataFieldByName('AllowedLoginCountries')->isReadonly());
        $this->assertNotNull($fields->dataFieldByName('SuspiciousLoginAttempts'));
    }

    public function testManagePermissionEditsOtherMembersButNotItself(): void
    {
        $member = Member::create(['Email' => 'member@example.com']);
        $member->write();

        $manager = $this->createMemberWithPermission(SuspiciousLoginAttempt::PERMISSION_MANAGE_COUNTRIES);
        $this->logInAs($manager);

        $fields = $member->getCMSFields();
        $this->assertFalse($fields->dataFieldByName('AllowedLoginCountries')->isReadonly());
        $this->assertNull($fields->dataFieldByName('SuspiciousLoginAttempts'), 'History needs the view permission');

        $this->assertFalse($manager->canEditAllowedLoginCountries());
        $this->assertNull(
            $manager->getCMSFields()->dataFieldByName('AllowedLoginCountries'),
            'Without the view permission the tab is hidden on their own record'
        );
    }

    public function testAdministratorsCanChangeTheirOwn(): void
    {
        $admin = $this->createMemberWithPermission('ADMIN');
        $this->logInAs($admin);

        $this->assertTrue($admin->canEditAllowedLoginCountries());
        $this->assertFalse($admin->getCMSFields()->dataFieldByName('AllowedLoginCountries')->isReadonly());
    }

    public function testSavingWithoutPermissionKeepsTheOldValue(): void
    {
        $member = Member::create(['Email' => 'member@example.com', 'AllowedLoginCountries' => 'NZ']);
        $member->write();

        $this->logInAs($member);
        $member->AllowedLoginCountries = 'NZ, US, RU';
        $member->write();
        $this->assertSame('NZ', Member::get()->byID($member->ID)->AllowedLoginCountries);

        $this->logOut();
        $member->AllowedLoginCountries = 'NZ, AU';
        $member->write();
        $this->assertSame('NZ, AU', Member::get()->byID($member->ID)->AllowedLoginCountries, 'Tasks and imports can set it');
    }

    public function testAttemptDetailEscapesReasonsAndLabelsReportedLogins(): void
    {
        $attempt = SuspiciousLoginAttempt::create([
            'Successful' => true,
            'Reported' => true,
            'RiskScore' => 50,
            'RiskLevel' => 'medium',
        ]);
        $attempt->setReasonsList([['check' => 'x', 'score' => 50, 'reason' => '<script>alert(1)</script>']]);
        $attempt->write();

        $this->assertSame('Reported by member', $attempt->getSuccessfulLabel());
        $content = $attempt->getCMSFields()->fieldByName('Root.Main.Reasons')->getContent();
        $this->assertStringNotContainsString('<script>', $content);
        $this->assertStringContainsString('&lt;script&gt;', $content);
    }

    public function testFailedLoginDetailHasNoReasons(): void
    {
        $attempt = SuspiciousLoginAttempt::create(['Successful' => false]);
        $attempt->write();

        $fields = $attempt->getCMSFields();
        $this->assertSame('Not scored', $fields->dataFieldByName('RiskLabel')->getValue());
        $this->assertNull($fields->fieldByName('Root.Main.Reasons'));
    }

    public function testAttemptsAreReadOnly(): void
    {
        $attempt = SuspiciousLoginAttempt::create(['Successful' => true, 'RiskScore' => 10, 'RiskLevel' => 'low']);
        $attempt->setReasonsList([['check' => 'x', 'score' => 10, 'reason' => 'Login from a new device']]);
        $attempt->write();

        $this->logInWithPermission(SuspiciousLoginAttempt::PERMISSION_VIEW);
        $this->assertTrue($attempt->canView());
        $this->assertFalse($attempt->canEdit());
        $this->assertFalse($attempt->canDelete());
        $fields = $attempt->getCMSFields();
        $this->assertTrue($fields->dataFieldByName('RiskLabel')->isReadonly());
        $this->assertSame('Low (10)', $fields->dataFieldByName('RiskLabel')->getValue());
        $this->assertStringContainsString('Login from a new device', $fields->fieldByName('Root.Main.Reasons')->getContent());
        $this->assertNull($fields->dataFieldByName('IdentifierHash'), 'Hashes mean nothing to an admin');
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

    /** @return array<string, array{string, ?string}> */
    public static function provideCountries(): array
    {
        return [
            'codes are tidied' => ['nz, au;GB nz', 'NZ, AU, GB'],
            'empty clears the list' => ['', null],
        ];
    }

    #[DataProvider('provideCountries')]
    public function testAllowedCountriesAreTidied(string $input, ?string $expected): void
    {
        $member = Member::create(['Email' => 'member@example.com', 'AllowedLoginCountries' => 'NZ']);
        $member->write();
        $member->AllowedLoginCountries = $input;
        $member->write();

        $this->assertSame($expected, Member::get()->byID($member->ID)->AllowedLoginCountries);
    }

    /** @return array<string, array{string}> */
    public static function provideInvalidCountries(): array
    {
        return ['name' => ['New Zealand'], 'three letters' => ['NZL, AUS'], 'not a code' => ['NZ, UK']];
    }

    #[DataProvider('provideInvalidCountries')]
    public function testInvalidCountriesAreRejected(string $input): void
    {
        $member = Member::create(['Email' => 'member@example.com', 'AllowedLoginCountries' => 'NZ']);
        $member->write();
        $member->AllowedLoginCountries = $input;

        $this->expectException(ValidationException::class);
        $this->expectExceptionMessage('Not a two-letter country code');
        $member->write();
    }
}
