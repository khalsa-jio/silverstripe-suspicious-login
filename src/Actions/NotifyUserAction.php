<?php

namespace KhalsaJio\SuspiciousLogin\Actions;

use KhalsaJio\SuspiciousLogin\Jobs\SendSuspiciousLoginEmailJob;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\Core\Injector\Injector;
use Symbiote\QueuedJobs\Services\QueuedJobService;

/**
 * Emails the member about the login, with a link to report it if it wasn't them.
 * The email is sent from a queued job when symbiote/silverstripe-queuedjobs is installed
 * and `queue_emails` is enabled.
 */
class NotifyUserAction extends Action
{
    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        $member = $attempt->Member();

        if (!$member->exists() || !$member->Email) {
            return;
        }

        $mailer = SuspiciousLogin::singleton();
        $reportLink = $mailer->createReportLink($attempt);

        if (SuspiciousLogin::config()->get('queue_emails') && class_exists(QueuedJobService::class)) {
            Injector::inst()->get(QueuedJobService::class)
                ->queueJob(Injector::inst()->create(SendSuspiciousLoginEmailJob::class, $attempt, $reportLink));

            return;
        }

        $mailer->sendMemberEmail($attempt, $reportLink);
    }
}
