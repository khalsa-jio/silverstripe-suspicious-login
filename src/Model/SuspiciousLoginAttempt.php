<?php

namespace KhalsaJio\SuspiciousLogin\Model;

use KhalsaJio\SuspiciousLogin\Enums\RiskLevel;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use SilverStripe\Forms\ReadonlyField;
use SilverStripe\ORM\DataList;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\PermissionProvider;

/**
 * One recorded login attempt, successful or not, with its location and risk assessment.
 *
 * @property bool $Successful
 * @property bool $Blocked
 * @property bool $Reported
 * @property ?string $Identifier
 * @property ?string $IPAddress
 * @property ?string $UserAgent
 * @property ?string $DeviceFingerprint
 * @property ?string $CountryCode
 * @property ?string $City
 * @property float $Latitude
 * @property float $Longitude
 * @property bool $HasCoordinates
 * @property int $RiskScore
 * @property ?string $RiskLevel
 * @property ?string $Reasons
 * @property ?string $Properties
 * @property ?string $ReportTokenHash
 * @property int $MemberID
 * @method Member Member()
 */
class SuspiciousLoginAttempt extends DataObject implements PermissionProvider
{
    public const string PERMISSION_VIEW = 'VIEW_SUSPICIOUS_LOGIN_ATTEMPTS';

    private static string $table_name = 'SuspiciousLoginAttempt';

    private static string $singular_name = 'Login attempt';

    private static string $plural_name = 'Login attempts';

    private static array $db = [
        'Successful' => 'Boolean',
        'Blocked' => 'Boolean',
        'Reported' => 'Boolean',
        'Identifier' => 'Varchar(255)',
        'IPAddress' => 'Varchar(45)',
        'UserAgent' => 'Text',
        'DeviceFingerprint' => 'Varchar(64)',
        'CountryCode' => 'Varchar(2)',
        'City' => 'Varchar(255)',
        'Latitude' => 'Decimal(10,7)',
        'Longitude' => 'Decimal(10,7)',
        'HasCoordinates' => 'Boolean',
        'RiskScore' => 'Int',
        'RiskLevel' => "Enum('low,medium,high', null)",
        'Reasons' => 'Text',
        'Properties' => 'Text',
        'ReportTokenHash' => 'Varchar(64)',
    ];

    private static array $has_one = [
        'Member' => Member::class,
    ];

    private static array $indexes = [
        'IPAddressCreated' => ['columns' => ['IPAddress', 'Created']],
        'MemberCreated' => ['columns' => ['MemberID', 'Created']],
    ];

    private static string $default_sort = '"Created" DESC, "ID" DESC';

    private static array $summary_fields = [
        'Created.Nice' => 'Time',
        'Member.Email' => 'Member',
        'Identifier' => 'Identifier',
        'SuccessfulLabel' => 'Result',
        'IPAddress' => 'IP address',
        'PlaceLabel' => 'Location',
        'RiskScore' => 'Score',
        'RiskLevel' => 'Risk',
    ];

    private static array $searchable_fields = [
        'Identifier',
        'IPAddress',
        'CountryCode',
        'RiskLevel',
        'Successful',
        'Blocked',
        'Reported',
    ];

    public function populateDefaults()
    {
        parent::populateDefaults();
        $this->Created = DBDatetime::now()->Rfc2822();

        return $this;
    }

    public function getRiskLevelEnum(): ?RiskLevel
    {
        return $this->RiskLevel ? RiskLevel::tryFrom($this->RiskLevel) : null;
    }

    public function isAssessed(): bool
    {
        return $this->getRiskLevelEnum() !== null;
    }

    public function isSuspicious(): bool
    {
        $level = $this->getRiskLevelEnum();

        return $level !== null && $level !== RiskLevel::Low;
    }

    /**
     * @return array<int, array{check: string, score: int, reason: string}>
     */
    public function getReasonsList(): array
    {
        return $this->decodeJson($this->Reasons);
    }

    /**
     * @param array<int, array{check: string, score: int, reason: string}>|null $reasons
     */
    public function setReasonsList(?array $reasons): static
    {
        $this->Reasons = $reasons === null ? null : json_encode($reasons, JSON_UNESCAPED_UNICODE);

        return $this;
    }

    /**
     * @return array<string, mixed>
     */
    public function getPropertiesList(): array
    {
        return $this->decodeJson($this->Properties);
    }

    /**
     * @param array<string, mixed> $properties
     */
    public function setPropertiesList(array $properties): static
    {
        $this->Properties = $properties ? json_encode($properties, JSON_UNESCAPED_UNICODE) : null;

        return $this;
    }

    public function getProperty(string $name, mixed $default = null): mixed
    {
        $value = $this->getPropertiesList();

        foreach (explode('.', $name) as $segment) {
            if (!is_array($value) || !array_key_exists($segment, $value)) {
                return $default;
            }
            $value = $value[$segment];
        }

        return $value;
    }

    public function getLocation(): ?Location
    {
        if (!$this->CountryCode) {
            return null;
        }

        return new Location(
            $this->CountryCode,
            $this->City ?: null,
            $this->HasCoordinates ? (float) $this->Latitude : null,
            $this->HasCoordinates ? (float) $this->Longitude : null,
        );
    }

    public function setLocation(?Location $location): static
    {
        $this->CountryCode = $location?->countryCode;
        $this->City = $location?->city;
        $this->HasCoordinates = (bool) $location?->hasCoordinates();
        $this->Latitude = $location?->latitude ?? 0;
        $this->Longitude = $location?->longitude ?? 0;

        return $this;
    }

    public function getCreatedTimestamp(): int
    {
        return $this->dbObject('Created')->getTimestamp() ?: DBDatetime::now()->getTimestamp();
    }

    /**
     * Other attempts by the same member, up to this attempt's time, excluding this one.
     */
    public function history(): DataList
    {
        $list = static::get()
            ->filter([
                'MemberID' => (int) $this->MemberID,
                'Created:LessThanOrEqual' => $this->Created ?: DBDatetime::now()->Rfc2822(),
            ]);

        if ($this->isInDB()) {
            $list = $list->exclude('ID', $this->ID);
        }

        return $list;
    }

    /**
     * Successful logins that weren't blocked or reported: the devices, IPs and places the member uses.
     */
    public static function trusted(DataList $list): DataList
    {
        return $list->filter(['Successful' => true, 'Blocked' => false, 'Reported' => false]);
    }

    public static function failed(DataList $list): DataList
    {
        return $list->filter('Successful', false);
    }

    public static function since(DataList $list, int $timestamp): DataList
    {
        return $list->filter('Created:GreaterThanOrEqual', date('Y-m-d H:i:s', $timestamp));
    }

    public function getSuccessfulLabel(): string
    {
        if ($this->Blocked) {
            return _t(__CLASS__ . '.BLOCKED', 'Blocked');
        }

        return $this->Successful
            ? _t(__CLASS__ . '.SUCCESSFUL', 'Successful')
            : _t(__CLASS__ . '.FAILED', 'Failed');
    }

    public function getPlaceLabel(): string
    {
        return implode(', ', array_filter([$this->City, $this->CountryCode]));
    }

    public function getReasonsSummary(): string
    {
        return implode("\n", array_map(
            fn (array $reason) => sprintf('+%d %s', $reason['score'], $reason['reason']),
            $this->getReasonsList()
        ));
    }

    public function getCMSFields()
    {
        $fields = parent::getCMSFields();
        $fields->removeByName(['ReportTokenHash', 'Reasons', 'Properties', 'HasCoordinates']);
        $fields->addFieldsToTab('Root.Main', [
            ReadonlyField::create('ReasonsSummary', _t(__CLASS__ . '.REASONS', 'Reasons')),
            ReadonlyField::create('PropertiesJson', _t(__CLASS__ . '.PROPERTIES', 'Properties'))
                ->setValue($this->Properties),
        ]);

        return $fields->makeReadonly();
    }

    public function canView($member = null)
    {
        return Permission::checkMember($member, self::PERMISSION_VIEW);
    }

    public function canEdit($member = null)
    {
        return false;
    }

    public function canCreate($member = null, $context = [])
    {
        return false;
    }

    public function canDelete($member = null)
    {
        return Permission::checkMember($member, 'ADMIN');
    }

    public function providePermissions()
    {
        return [
            self::PERMISSION_VIEW => [
                'name' => _t(__CLASS__ . '.PERMISSION_VIEW', 'View login attempts and their risk scores'),
                'category' => _t(
                    'SilverStripe\\Security\\Permission.PERMISSIONS_CATEGORY',
                    'Roles and access permissions'
                ),
            ],
        ];
    }

    public static function pruneOlderThanDays(int $days): int
    {
        $cutoff = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - $days * 86400);
        $list = static::get()->filter('Created:LessThanOrEqual', $cutoff);
        $count = $list->count();
        $list->removeAll();

        return $count;
    }

    private function decodeJson(?string $json): array
    {
        if (!$json) {
            return [];
        }

        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
