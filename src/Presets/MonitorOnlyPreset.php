<?php

namespace KhalsaJio\SuspiciousLogin\Presets;

use KhalsaJio\SuspiciousLogin\Actions\Action;

/**
 * Runs the DefaultPreset checks and records the results, but takes no action.
 * Use it to tune checks and thresholds before you notify or block anyone.
 */
class MonitorOnlyPreset extends DefaultPreset
{
    public function onMediumRisk(): Action|array
    {
        return [];
    }

    public function onHighRisk(): Action|array
    {
        return [];
    }
}
