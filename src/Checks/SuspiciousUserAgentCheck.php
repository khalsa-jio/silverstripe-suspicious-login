<?php

namespace KhalsaJio\SuspiciousLogin\Checks;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

/**
 * Flags logins without a user agent or from HTTP clients and headless browsers that people don't log in with.
 */
class SuspiciousUserAgentCheck extends Check
{
    protected int $score = 20;

    /** @var array<int, string> */
    protected array $patterns = [
        'curl',
        'wget',
        'python-requests',
        'python-urllib',
        'go-http-client',
        'java/',
        'okhttp',
        'libwww-perl',
        'scrapy',
        'headlesschrome',
        'phantomjs',
        'selenium',
        'puppeteer',
        'playwright',
    ];

    /** @param array<int, string> $patterns */
    public function patterns(array $patterns): static
    {
        $this->patterns = array_map(strtolower(...), $patterns);

        return $this;
    }

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        $userAgent = strtolower(trim((string) $attempt->UserAgent));

        if ($userAgent === '') {
            return $this->flag(_t(__CLASS__ . '.EMPTY', 'Login without a user agent'));
        }

        foreach ($this->patterns as $pattern) {
            if (str_contains($userAgent, $pattern)) {
                return $this->flag(_t(
                    __CLASS__ . '.AUTOMATED',
                    'Login from an automated client ({client})',
                    ['client' => $pattern]
                ));
            }
        }

        return $this->pass();
    }
}
