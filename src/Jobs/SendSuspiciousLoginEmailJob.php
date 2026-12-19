<?php

namespace KhalsaJio\SuspiciousLogin\Jobs;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use Symbiote\QueuedJobs\Services\AbstractQueuedJob;

if (!class_exists(AbstractQueuedJob::class)) {
    return;
}

/**
 * Sends the suspicious login email outside the login request.
 */
class SendSuspiciousLoginEmailJob extends AbstractQueuedJob
{
    public function __construct(?SuspiciousLoginAttempt $attempt = null, ?string $reportLink = null)
    {
        if ($attempt) {
            $this->AttemptID = $attempt->ID;
            $this->ReportLink = $reportLink;
        }
    }

    public function getTitle()
    {
        return 'Send suspicious login email for attempt #' . $this->AttemptID;
    }

    public function process(): void
    {
        $attempt = SuspiciousLoginAttempt::get()->byID((int) $this->AttemptID);

        if ($attempt) {
            SuspiciousLogin::singleton()->sendMemberEmail($attempt, $this->ReportLink);
        }

        $this->isComplete = true;
    }
}
