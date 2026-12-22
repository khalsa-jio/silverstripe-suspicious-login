<?php

namespace KhalsaJio\SuspiciousLogin\Tests\Fake;

use SilverStripe\Core\Extension;
use SilverStripe\Core\Validation\ValidationResult;
use SilverStripe\Dev\TestOnly;

class InvalidMemberExtension extends Extension implements TestOnly
{
    protected function updateValidate(ValidationResult $result): void
    {
        $result->addError('Unrelated invalid data');
    }
}
