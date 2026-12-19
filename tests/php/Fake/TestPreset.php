<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Actions\BlockLoginAction;
use KhalsaJio\SuspiciousLogin\Checks\NewDeviceCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewIpCheck;
use KhalsaJio\SuspiciousLogin\Presets\Preset;
use SilverStripe\Dev\TestOnly;

class TestPreset extends Preset implements TestOnly
{
    protected ?int $highRiskThreshold = 60;

    public function checks(): array
    {
        return [
            NewDeviceCheck::new()->score(40),
            NewIpCheck::new()->score(30),
        ];
    }

    public function onHighRisk(): Action|array
    {
        return BlockLoginAction::new();
    }
}
