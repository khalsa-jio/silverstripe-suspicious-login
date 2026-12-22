<?php

namespace KhalsaJio\SuspiciousLogin\Model;

use KhalsaJio\SuspiciousLogin\Enums\RiskLevel;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\Jobs\PruneSuspiciousLoginAttemptsJob;
use SilverStripe\Forms\FieldList;
use SilverStripe\Forms\HeaderField;
use SilverStripe\Forms\LiteralField;
use SilverStripe\Forms\ReadonlyField;
use SilverStripe\Forms\Tab;
use SilverStripe\Forms\TabSet;
use SilverStripe\ORM\DataList;
use SilverStripe\ORM\DataObject;
use SilverStripe\ORM\DB;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\ORM\Queries\SQLDelete;
use SilverStripe\Security\Member;
use SilverStripe\Security\Permission;
use SilverStripe\Security\PermissionProvider;
use Symbiote\QueuedJobs\Services\QueuedJobService;

/**
 * One recorded login attempt, successful or not, with its location and risk assessment.
 *
 * @property bool $Successful
 * @property bool $Blocked
 * @property bool $Reported
 * @property ?string $IdentifierHash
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

    public const string PERMISSION_MANAGE_COUNTRIES = 'MANAGE_ALLOWED_LOGIN_COUNTRIES';

    private static string $table_name = 'SuspiciousLoginAttempt';

    private static string $singular_name = 'Login attempt';

    private static string $plural_name = 'Login attempts';

    private static array $db = [
        'Successful' => 'Boolean',
        'Blocked' => 'Boolean',
        'Reported' => 'Boolean',
        'IdentifierHash' => 'Varchar(64)',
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
        'Created' => true,
    ];

    private static string $default_sort = '"Created" DESC, "ID" DESC';

    private static array $summary_fields = [
        'Created.Nice' => 'Time',
        'Member.Email' => 'Member',
        'SuccessfulLabel' => 'Result',
        'IPAddress' => 'IP address',
        'PlaceLabel' => 'Location',
        'RiskScoreLabel' => 'Score',
        'RiskLevel' => 'Risk',
    ];

    private static array $searchable_fields = [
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
        $this->Reasons = $reasons === null ? null : (json_encode($reasons, JSON_UNESCAPED_UNICODE) ?: null);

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
        $this->Properties = $properties ? (json_encode($properties, JSON_UNESCAPED_UNICODE) ?: null) : null;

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
        // City-level precision (about 1 km) is enough for impossible travel and stores less about the member
        $this->Latitude = round($location->latitude ?? 0, 2);
        $this->Longitude = round($location->longitude ?? 0, 2);

        return $this;
    }

    public function getCreatedTimestamp(): int
    {
        /** @var DBDatetime $created */
        $created = $this->dbObject('Created');

        return $created->getTimestamp() ?: DBDatetime::now()->getTimestamp();
    }

    /**
     * Other attempts by the same member, up to this attempt's time, excluding this one.
     */
    public function history(): DataList
    {
        $list = SuspiciousLoginAttempt::get()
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

        if ($this->Reported) {
            return _t(__CLASS__ . '.REPORTED', 'Reported by member');
        }

        return $this->Successful
            ? _t(__CLASS__ . '.SUCCESSFUL', 'Successful')
            : _t(__CLASS__ . '.FAILED', 'Failed');
    }

    public function getRiskScoreLabel(): string
    {
        return $this->isAssessed() ? (string) $this->RiskScore : '';
    }

    public function getPlaceLabel(): string
    {
        return implode(', ', array_filter([$this->City, $this->CountryCode]));
    }

    public function getReasonsSummary(): string
    {
        return implode("\n", array_map(
            fn (array $reason): string => sprintf('+%d %s', $reason['score'], $reason['reason']),
            $this->getReasonsList()
        ));
    }

    public function getRiskLabel(): string
    {
        if (!$this->isAssessed()) {
            return _t(__CLASS__ . '.NOT_SCORED', 'Not scored');
        }

        return sprintf('%s (%d)', ucfirst((string) $this->RiskLevel), $this->RiskScore);
    }

    public function getCMSFields()
    {
        $unknown = _t(__CLASS__ . '.UNKNOWN', 'Unknown');
        $member = $this->Member();
        /** @var DBDatetime $created */
        $created = $this->dbObject('Created');

        $fields = FieldList::create(TabSet::create('Root', Tab::create('Main', _t(__CLASS__ . '.MAIN', 'Main'))));
        $fields->addFieldsToTab('Root.Main', [
            ReadonlyField::create('Time', _t(__CLASS__ . '.TIME', 'Time'), $created->Nice()),
            ReadonlyField::create('ResultLabel', _t(__CLASS__ . '.RESULT', 'Result'), $this->getSuccessfulLabel()),
            ReadonlyField::create(
                'MemberLabel',
                _t(__CLASS__ . '.MEMBER', 'Member'),
                $member->exists() ? trim($member->getName() . ' <' . $member->Email . '>') : $unknown
            ),
            ReadonlyField::create('RiskLabel', _t(__CLASS__ . '.RISK', 'Risk'), $this->getRiskLabel()),
            HeaderField::create('WhereHeader', _t(__CLASS__ . '.WHERE_FROM', 'Where it came from'), 3),
            ReadonlyField::create('Place', _t(__CLASS__ . '.LOCATION', 'Location'), $this->getPlaceLabel() ?: $unknown),
            ReadonlyField::create('IP', _t(__CLASS__ . '.IP_ADDRESS', 'IP address'), $this->IPAddress ?: $unknown),
            ReadonlyField::create('Browser', _t(__CLASS__ . '.DEVICE', 'Device'), $this->UserAgent ?: $unknown),
            ReadonlyField::create(
                'Fingerprint',
                _t(__CLASS__ . '.DEVICE_FINGERPRINT', 'Device fingerprint'),
                $this->DeviceFingerprint ?: $unknown
            ),
        ]);

        if ($this->isAssessed()) {
            $fields->insertAfter('RiskLabel', $this->reasonsField());
        }

        if ($this->Properties) {
            $fields->addFieldToTab(
                'Root.Main',
                ReadonlyField::create('PropertiesJson', _t(__CLASS__ . '.PROPERTIES', 'Properties'), $this->Properties)
            );
        }

        $this->extend('updateCMSFields', $fields);

        return $fields;
    }

    private function reasonsField(): LiteralField
    {
        $items = array_map(
            fn (array $reason): string => sprintf(
                '<li><strong>+%d</strong> %s</li>',
                (int) $reason['score'],
                htmlspecialchars((string) $reason['reason'], ENT_QUOTES)
            ),
            $this->getReasonsList()
        );

        $content = $items
            ? '<ul class="list-unstyled mb-0">' . implode('', $items) . '</ul>'
            : htmlspecialchars(_t(__CLASS__ . '.NO_REASONS', 'Nothing unusual'), ENT_QUOTES);

        return LiteralField::create('Reasons', sprintf(
            '<div class="form-group field readonly"><label class="form__field-label">%s</label>'
            . '<div class="form__field-holder"><div class="form-control-static readonly">%s</div></div></div>',
            htmlspecialchars(_t(__CLASS__ . '.REASONS', 'Reasons'), ENT_QUOTES),
            $content
        ));
    }

    public function canView($member = null)
    {
        return (bool) Permission::checkMember($member, SuspiciousLoginAttempt::PERMISSION_VIEW);
    }

    public function canEdit($member = null)
    {
        return false;
    }

    /** @param array<string, mixed> $context */
    public function canCreate($member = null, $context = [])
    {
        return false;
    }

    public function canDelete($member = null)
    {
        return (bool) Permission::checkMember($member, 'ADMIN');
    }

    /** @return array<string, array{name: string, category: string, help?: string}> */
    public function providePermissions(): array
    {
        return [
            SuspiciousLoginAttempt::PERMISSION_VIEW => [
                'name' => _t(__CLASS__ . '.PERMISSION_VIEW', 'View login attempts and their risk scores'),
                'category' => _t(
                    'SilverStripe\\Security\\Permission.PERMISSIONS_CATEGORY',
                    'Roles and access permissions'
                ),
            ],
            SuspiciousLoginAttempt::PERMISSION_MANAGE_COUNTRIES => [
                'name' => _t(
                    __CLASS__ . '.PERMISSION_MANAGE_COUNTRIES',
                    "Change other members' allowed login countries"
                ),
                'help' => _t(
                    __CLASS__ . '.PERMISSION_MANAGE_COUNTRIES_HELP',
                    'Only administrators can change their own.'
                ),
                'category' => _t(
                    'SilverStripe\\Security\\Permission.PERMISSIONS_CATEGORY',
                    'Roles and access permissions'
                ),
            ],
        ];
    }

    public function requireDefaultRecords(): void
    {
        parent::requireDefaultRecords();

        if (class_exists(QueuedJobService::class)) {
            QueuedJobService::singleton()->queueJob(new PruneSuspiciousLoginAttemptsJob());
        }
    }

    /**
     * Deletes in one query, because a site under attack can collect a lot of failed attempts.
     * Delete hooks on the model don't run.
     */
    public static function pruneOlderThanDays(int $days): int
    {
        $cutoff = date('Y-m-d H:i:s', DBDatetime::now()->getTimestamp() - $days * 86400);
        $table = DataObject::getSchema()->tableName(SuspiciousLoginAttempt::class);
        SQLDelete::create("\"{$table}\"", ['"Created" <= ?' => $cutoff])->execute();

        return (int) DB::affected_rows();
    }

    /** @return array<mixed> */
    private function decodeJson(?string $json): array
    {
        if (!$json) {
            return [];
        }

        $decoded = json_decode($json, true);

        return is_array($decoded) ? $decoded : [];
    }
}
