<?php

namespace KhalsaJio\SuspiciousLogin\Jobs;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\ORM\FieldType\DBDatetime;
use Symbiote\QueuedJobs\Services\AbstractQueuedJob;
use Symbiote\QueuedJobs\Services\QueuedJobService;

if (!class_exists(AbstractQueuedJob::class)) {
    return;
}

/**
 * Deletes login attempts older than SuspiciousLogin.prune_after_days, then queues itself for the next day.
 * dev/build queues the first run.
 */
class PruneSuspiciousLoginAttemptsJob extends AbstractQueuedJob
{
    public function getTitle()
    {
        return 'Prune old suspicious login attempts';
    }

    public function process(): void
    {
        $days = (int) SuspiciousLogin::config()->get('prune_after_days');

        if ($days > 0) {
            $deleted = SuspiciousLoginAttempt::pruneOlderThanDays($days);
            $this->addMessage("Deleted {$deleted} login attempts older than {$days} days");
        }

        $this->isComplete = true;
    }

    public function afterComplete(): void
    {
        parent::afterComplete();

        $nextRun = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() + 86400);
        QueuedJobService::singleton()->queueJob(new PruneSuspiciousLoginAttemptsJob(), $nextRun);
    }
}
