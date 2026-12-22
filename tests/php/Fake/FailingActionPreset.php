<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Actions\BlockLoginAction;

class FailingActionPreset extends TestPreset
{
    public function onHighRisk(): Action|array
    {
        return [FailingAction::new(), BlockLoginAction::new()];
    }
}
