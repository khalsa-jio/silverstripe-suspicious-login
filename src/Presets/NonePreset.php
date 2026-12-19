<?php

namespace KhalsaJio\SuspiciousLogin\Presets;

/**
 * Records the login without looking up its location, scoring it or running actions.
 */
class NonePreset extends Preset
{
    public function checks(): array
    {
        return [];
    }
}
