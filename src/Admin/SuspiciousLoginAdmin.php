<?php

namespace KhalsaJio\SuspiciousLogin\Admin;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use SilverStripe\Admin\ModelAdmin;

class SuspiciousLoginAdmin extends ModelAdmin
{
    private static string $url_segment = 'login-attempts';

    private static string $menu_title = 'Login attempts';

    private static string $menu_icon_class = 'font-icon-lock';

    private static array $managed_models = [
        SuspiciousLoginAttempt::class,
    ];

    private static array $required_permission_codes = [
        SuspiciousLoginAttempt::PERMISSION_VIEW,
    ];

    /** @var bool */
    public $showImportForm = false;
}
