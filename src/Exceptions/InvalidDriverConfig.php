<?php

namespace KhalsaJio\SuspiciousLogin\Exceptions;

use RuntimeException;

class InvalidDriverConfig extends RuntimeException
{
    public static function maxmindNotInstalled(): InvalidDriverConfig
    {
        return new InvalidDriverConfig(
            'The MaxMind driver requires geoip2/geoip2. Run `composer require geoip2/geoip2`.'
        );
    }

    public static function maxmindDatabaseNotFound(string $path): InvalidDriverConfig
    {
        return new InvalidDriverConfig(
            "The MaxMind database could not be found at `{$path}`. Set MAXMIND_DATABASE_PATH."
        );
    }

    public static function missingAbuseIpDbKey(): InvalidDriverConfig
    {
        return new InvalidDriverConfig(
            'The AbuseIPDB driver requires an API key. Set ABUSEIPDB_KEY in your environment.'
        );
    }
}
