<?php

namespace KhalsaJio\SuspiciousLogin\Tests;

use SilverStripe\ORM\DataList;
use KhalsaJio\SuspiciousLogin\Jobs\PruneSuspiciousLoginAttemptsJob;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;
use SilverStripe\ORM\FieldType\DBDatetime;
use Symbiote\QueuedJobs\DataObjects\QueuedJobDescriptor;
use Symbiote\QueuedJobs\Services\QueuedJob;
use Symbiote\QueuedJobs\Services\QueuedJobService;

class PruneTest extends SuspiciousLoginTestCase
{
    public function testDefaultRetentionIs90Days(): void
    {
        $this->assertSame(90, SuspiciousLogin::config()->get('prune_after_days'));
    }

    public function testJobDeletesOldAttemptsAndQueuesTheNextRun(): void
    {
        DBDatetime::set_mock_now('2026-06-01 12:00:00');
        $member = $this->makeMember();
        $old = $this->previousLogin($member, ['Created' => '2026-02-01 12:00:00']);
        $recent = $this->previousLogin($member, ['Created' => '2026-05-01 12:00:00']);

        SuspiciousLoginAttempt::singleton()->requireDefaultRecords();
        $descriptor = $this->queuedPruneJobs()->first();
        $this->assertNotNull($descriptor, 'dev/build queues the first run');

        QueuedJobService::singleton()->runJob($descriptor->ID);

        $this->assertNull(SuspiciousLoginAttempt::get()->byID($old->ID));
        $this->assertNotNull(SuspiciousLoginAttempt::get()->byID($recent->ID));

        $next = $this->queuedPruneJobs()->first();
        $this->assertNotNull($next, 'The job queues itself again');
        $this->assertNotSame($descriptor->ID, $next->ID);
        $this->assertSame('2026-06-02 12:00:00', $next->StartAfter);
    }

    public function testZeroDaysKeepsEverything(): void
    {
        SuspiciousLogin::config()->set('prune_after_days', 0);
        $member = $this->makeMember();
        $attempt = $this->previousLogin($member, ['Created' => '2020-01-01 12:00:00']);

        SuspiciousLoginAttempt::singleton()->requireDefaultRecords();
        QueuedJobService::singleton()->runJob($this->queuedPruneJobs()->first()->ID);

        $this->assertNotNull(SuspiciousLoginAttempt::get()->byID($attempt->ID));
    }

    public function testDevBuildQueuesOnlyOneRun(): void
    {
        SuspiciousLoginAttempt::singleton()->requireDefaultRecords();
        SuspiciousLoginAttempt::singleton()->requireDefaultRecords();

        $this->assertSame(1, $this->queuedPruneJobs()->count());
    }

    private function queuedPruneJobs(): DataList
    {
        return QueuedJobDescriptor::get()->filter([
            'Implementation' => PruneSuspiciousLoginAttemptsJob::class,
            'JobStatus' => QueuedJob::STATUS_NEW,
        ]);
    }
}
