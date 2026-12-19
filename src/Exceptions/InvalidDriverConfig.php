<?php

namespace KhalsaJio\SuspiciousLogin\Exceptions;

use RuntimeException;

class InvalidDriverConfig extends RuntimeException
{
    public static function maxmindNotInstalled(): self
    {
        return new self('The MaxMind driver requires geoip2/geoip2. Run `composer require geoip2/geoip2`.');
    }

    public static function maxmindDatabaseNotFound(string $path): self
    {
        return new self("The MaxMind database could not be found at `{$path}`. Set MAXMIND_DATABASE_PATH.");
    }

    public static function missingAbuseIpDbKey(): self
    {
        return new self('The AbuseIPDB driver requires an API key. Set ABUSEIPDB_KEY in your environment.');
    }
}
