<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use SilverStripe\Core\Extension;
use SilverStripe\Dev\TestOnly;

class RecordingExtension extends Extension implements TestOnly
{
    public static array $calls = [];

    public static ?string $presetClass = null;

    protected function updatePresetClass(string &$presetClass, SuspiciousLoginAttempt $attempt): void
    {
        if (static::$presetClass) {
            $presetClass = static::$presetClass;
        }
    }

    protected function onLoginAttemptRecorded(SuspiciousLoginAttempt $attempt): void
    {
        static::$calls[] = 'recorded';
    }

    protected function onSuspiciousLoginDetected(SuspiciousLoginAttempt $attempt): void
    {
        static::$calls[] = 'detected';
    }

    protected function onSuspiciousLoginBlocked(SuspiciousLoginAttempt $attempt): void
    {
        static::$calls[] = 'blocked';
    }
}
