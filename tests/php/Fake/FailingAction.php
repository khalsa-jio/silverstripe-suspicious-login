<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use RuntimeException;
use SilverStripe\Dev\TestOnly;

class FailingAction extends Action implements TestOnly
{
    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        throw new RuntimeException('The mail server is down');
    }
}
