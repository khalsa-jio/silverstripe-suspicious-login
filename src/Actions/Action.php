<?php

namespace KhalsaJio\SuspiciousLogin\Actions;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use SilverStripe\Core\Injector\Injector;

abstract class Action
{
    public static function new(): static
    {
        return Injector::inst()->create(static::class);
    }

    abstract public function execute(SuspiciousLoginAttempt $attempt): void;
}
