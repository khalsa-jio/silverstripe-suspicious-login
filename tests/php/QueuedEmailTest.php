<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use KhalsaJio\SuspiciousLogin\Actions\NotifyUserAction;
use KhalsaJio\SuspiciousLogin\Jobs\SendSuspiciousLoginEmailJob;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Core\Injector\Injector;
use Symbiote\QueuedJobs\DataObjects\QueuedJobDescriptor;
use Symbiote\QueuedJobs\Services\QueuedJobService;

class QueuedEmailTest extends SuspiciousLoginTestCase
{
    public function testNotifyUserActionQueuesTheEmailAndTheJobSendsIt(): void
    {
        SuspiciousLogin::config()->set('queue_emails', true);
        $member = $this->makeMember();
        $attempt = SuspiciousLoginAttempt::create(['MemberID' => $member->ID, 'Successful' => true]);
        $attempt->write();

        NotifyUserAction::new()->execute($attempt);

        $this->assertNull($this->findEmail($member->Email), 'Nothing is sent during the login request');
        $descriptor = QueuedJobDescriptor::get()->filter('Implementation', SendSuspiciousLoginEmailJob::class)->first();
        $this->assertNotNull($descriptor, 'The email job was queued');

        Injector::inst()->get(QueuedJobService::class)->runJob($descriptor->ID);

        $email = $this->findEmail($member->Email);
        $this->assertNotNull($email, 'The queued job sent the email');
        $this->assertStringContainsString('suspicious-login/report/' . $attempt->ID . '/', $email['Content']);
        $this->assertStringNotContainsString(
            'suspicious-login/report/',
            (string) QueuedJobDescriptor::get()->byID($descriptor->ID)->SavedJobData,
            'The link does not stay in the queue table'
        );
    }

    public function testEmailIsSentDirectlyWhenQueueingIsOff(): void
    {
        SuspiciousLogin::config()->set('queue_emails', false);
        $member = $this->makeMember();
        $attempt = SuspiciousLoginAttempt::create(['MemberID' => $member->ID, 'Successful' => true]);
        $attempt->write();

        NotifyUserAction::new()->execute($attempt);

        $this->assertEmailSent($member->Email);
    }
}
