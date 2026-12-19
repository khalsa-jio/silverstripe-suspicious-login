<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

readonly class CheckResult
{
    public function __construct(
        public string $check,
        public bool $suspicious,
        public int $score = 0,
        public ?string $reason = null,
    ) {
    }

    public static function passed(string $check): CheckResult
    {
        return new CheckResult($check, suspicious: false);
    }

    public static function suspicious(string $check, int $score, string $reason): CheckResult
    {
        return new CheckResult($check, suspicious: true, score: $score, reason: $reason);
    }
}
