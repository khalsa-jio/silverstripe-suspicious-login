<?php

namespace KhalsaJio\SuspiciousLogin\Geolocation;

use GeoIp2\Database\Reader;
use GeoIp2\Exception\AddressNotFoundException;
use KhalsaJio\SuspiciousLogin\Exceptions\InvalidDriverConfig;
use MaxMind\Db\Reader\InvalidDatabaseException;
use SilverStripe\Core\Environment;

/**
 * Looks up IP addresses in a local GeoLite2 City or GeoIP2 City database.
 * Requires `composer require geoip2/geoip2`. Set MAXMIND_DATABASE_PATH or pass the path.
 */
class MaxmindDriver implements GeolocationDriver
{
    protected ?Reader $reader = null;

    public function __construct(
        protected ?string $databasePath = null,
    ) {
        $this->databasePath ??= Environment::getEnv('MAXMIND_DATABASE_PATH') ?: null;
    }

    public function locate(string $ip): ?Location
    {
        try {
            $record = $this->reader()->city($ip);
        } catch (AddressNotFoundException | InvalidDatabaseException) {
            return null;
        }

        if (!$record->country->isoCode) {
            return null;
        }

        return new Location(
            countryCode: $record->country->isoCode,
            city: $record->city->name,
            latitude: $record->location->latitude,
            longitude: $record->location->longitude,
        );
    }

    protected function reader(): Reader
    {
        if ($this->reader) {
            return $this->reader;
        }

        if (!class_exists(Reader::class)) {
            throw InvalidDriverConfig::maxmindNotInstalled();
        }

        if (!$this->databasePath || !file_exists($this->databasePath)) {
            throw InvalidDriverConfig::maxmindDatabaseNotFound((string) $this->databasePath);
        }

        return $this->reader = new Reader($this->databasePath);
    }
}
