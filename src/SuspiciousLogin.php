<?php

namespace KhalsaJio\SuspiciousLogin;

use KhalsaJio\SuspiciousLogin\Fingerprinters\DeviceFingerprinter;
use KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver;
use KhalsaJio\SuspiciousLogin\Geolocation\Location;
use KhalsaJio\SuspiciousLogin\IpReputation\IpReputation;
use KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\Presets\DefaultPreset;
use KhalsaJio\SuspiciousLogin\Presets\NonePreset;
use KhalsaJio\SuspiciousLogin\Presets\Preset;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Director;
use SilverStripe\Control\Email\Email;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse_Exception;
use SilverStripe\Control\NullHTTPRequest;
use SilverStripe\Core\Config\Configurable;
use SilverStripe\Core\Environment;
use SilverStripe\Core\Extensible;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\Model\ArrayData;
use SilverStripe\Model\List\ArrayList;
use SilverStripe\ORM\FieldType\DBDatetime;
use SilverStripe\Security\Member;
use SilverStripe\SiteConfig\SiteConfig;
use Symfony\Component\Mailer\Exception\TransportExceptionInterface;
use Throwable;

/**
 * Records login attempts, scores successful logins with the preset's checks
 * and runs the preset's actions for suspicious ones.
 *
 * Extension hooks: updatePresetClass, updateAttemptProperties, updateShouldRecord,
 * onLoginAttemptRecorded, onSuspiciousLoginDetected, onSuspiciousLoginBlocked,
 * onSuspiciousLoginReported, updateSuspiciousLoginEmail, updateAdminNotificationEmail.
 */
class SuspiciousLogin
{
    use Configurable;
    use Extensible;
    use Injectable;

    /**
     * When disabled, logins are not recorded or assessed automatically.
     * Calling recordSuccessfulLogin() and friends directly still works.
     */
    private static bool $enabled = true;

    /**
     * The preset class used for every login, unless an extension changes it
     * with updatePresetClass().
     */
    private static string $preset = DefaultPreset::class;

    /**
     * ISO country codes members may log in from when their own "Allowed login countries"
     * field is empty. Empty means every country is allowed. Used by CountryCheck.
     */
    private static array $allowed_countries = [];

    /**
     * The scores at which medium and high risk start. Presets can override them.
     */
    private static array $risk_thresholds = [
        'medium' => 40,
        'high' => 70,
    ];

    /**
     * How long the location and reputation of an IP address are cached, in seconds.
     */
    private static int $geolocation_cache_ttl = 604800;

    private static int $ip_reputation_cache_ttl = 86400;

    /**
     * Send NotifyUserAction emails from a queued job when symbiote/silverstripe-queuedjobs is installed.
     */
    private static bool $queue_emails = true;

    /**
     * Addresses NotifyAdminsAction emails when it isn't given any.
     */
    private static array $admin_notification_emails = [];

    /**
     * Login attempts older than this many days are deleted, daily by PruneSuspiciousLoginAttemptsJob when
     * queuedjobs is installed, or by PruneSuspiciousLoginAttemptsTask from cron. 0 keeps them forever.
     */
    private static int $prune_after_days = 90;

    /**
     * Include a "this wasn't me" link in the email to the member.
     */
    private static bool $enable_report_link = true;

    /**
     * How many days the "this wasn't me" link stays valid.
     */
    private static int $report_link_lifetime_days = 7;

    /**
     * What happens when a member reports a login as not theirs.
     */
    private static array $on_report = [
        'lock_account_minutes' => 1440,
        'revoke_remember_me_tokens' => true,
        'revoke_sessions' => true,
        'send_password_reset' => true,
    ];

    private static array $dependencies = [
        'GeolocationDriver' => '%$' . GeolocationDriver::class,
        'IpReputationDriver' => '%$' . IpReputationDriver::class,
        'DeviceFingerprinter' => '%$' . DeviceFingerprinter::class,
    ];

    public ?GeolocationDriver $GeolocationDriver = null;

    public ?IpReputationDriver $IpReputationDriver = null;

    public ?DeviceFingerprinter $DeviceFingerprinter = null;

    public ?CacheInterface $Cache = null;

    public static function currentRequest(): HTTPRequest
    {
        if (Injector::inst()->has(HTTPRequest::class)) {
            $request = Injector::inst()->get(HTTPRequest::class);
            if ($request instanceof HTTPRequest) {
                return $request;
            }
        }

        $controllerRequest = Controller::curr()?->getRequest();
        if ($controllerRequest) {
            return $controllerRequest;
        }

        return new NullHTTPRequest();
    }

    public function isEnabled(): bool
    {
        return (bool) static::config()->get('enabled');
    }

    /**
     * The countries the member may log in from: their own list, otherwise the site-wide list.
     *
     * @return array<int, string>
     */
    public function allowedCountriesFor(?Member $member): array
    {
        $codes = $member?->exists() ? (string) $member->AllowedLoginCountries : '';

        if (trim($codes) === '') {
            return array_map(strtoupper(...), (array) static::config()->get('allowed_countries'));
        }

        return array_values(array_filter(array_map(
            fn (string $code): string => strtoupper(trim($code)),
            preg_split('/[\s,]+/', $codes) ?: []
        )));
    }

    public function preset(?SuspiciousLoginAttempt $attempt = null): Preset
    {
        $presetClass = static::config()->get('preset');

        if ($attempt) {
            $this->extend('updatePresetClass', $presetClass, $attempt);
        }

        return Injector::inst()->create($presetClass);
    }

    public function shouldRecord(Member $member, HTTPRequest $request): bool
    {
        $shouldRecord = true;
        $this->extend('updateShouldRecord', $shouldRecord, $member, $request);

        return (bool) $shouldRecord;
    }

    /**
     * Records and assesses a successful login, then runs the preset's actions for its risk level.
     *
     * @param array<string, mixed> $properties
     */
    public function recordSuccessfulLogin(
        Member $member,
        ?HTTPRequest $request = null,
        array $properties = [],
    ): SuspiciousLoginAttempt {
        $request ??= static::currentRequest();

        $attempt = $this->newAttempt($request, $member, true, $properties);
        $preset = $this->preset($attempt);

        $this->fillLocation($attempt, $preset, $request);
        $this->assess($attempt, $preset)->write();

        $this->runSafely(fn () => $this->extend('onLoginAttemptRecorded', $attempt), 'onLoginAttemptRecorded');

        if (!$attempt->isSuspicious()) {
            return $attempt;
        }

        $this->runSafely(fn () => $this->extend('onSuspiciousLoginDetected', $attempt), 'onSuspiciousLoginDetected');

        foreach ($preset->actions($attempt->getRiskLevelEnum()) as $action) {
            $this->runSafely(fn () => $action->execute($attempt), $action::class);
        }

        return $attempt;
    }

    /**
     * Logs a failure instead of letting it stop the steps after it, so that a mail server that is down
     * can't keep BlockLoginAction from running. Responses, such as the one that blocks a login, pass through.
     */
    protected function runSafely(callable $step, string $name): void
    {
        try {
            $step();
        } catch (HTTPResponse_Exception $e) {
            throw $e;
        } catch (Throwable $e) {
            Injector::inst()->get(LoggerInterface::class)->error(
                "Suspicious login step {$name} failed: " . $e->getMessage(),
                ['exception' => $e]
            );
        }
    }

    /**
     * Builds and assesses the attempt recordSuccessfulLogin() would record,
     * without saving it, calling hooks or running actions.
     *
     * @param array<string, mixed> $properties
     */
    public function assessLogin(
        Member $member,
        ?HTTPRequest $request = null,
        array $properties = [],
    ): SuspiciousLoginAttempt {
        $request ??= static::currentRequest();

        $attempt = $this->newAttempt($request, $member, true, $properties);
        $preset = $this->preset($attempt);

        $this->fillLocation($attempt, $preset, $request);

        return $this->assess($attempt, $preset);
    }

    /**
     * Keyed hash of the email or username typed into the login form. Only equality is needed, and the raw
     * value can be a password typed into the wrong box, so it is never stored.
     */
    public function hashIdentifier(?string $identifier): ?string
    {
        $identifier = mb_strtolower(trim((string) $identifier));
        if ($identifier === '') {
            return null;
        }

        return hash_hmac('sha256', $identifier, (string) Environment::getEnv('SUSPICIOUS_LOGIN_HASH_KEY'));
    }

    /**
     * @param array<string, mixed> $properties
     */
    public function recordFailedLogin(
        ?Member $member,
        ?string $identifier = null,
        ?HTTPRequest $request = null,
        array $properties = [],
    ): SuspiciousLoginAttempt {
        $attempt = $this->newAttempt($request ?? static::currentRequest(), $member, false, $properties);
        $attempt->IdentifierHash = $this->hashIdentifier($identifier);
        $attempt->write();

        $this->extend('onLoginAttemptRecorded', $attempt);

        return $attempt;
    }

    /**
     * Fills the attempt's risk score, level and reasons without saving it.
     * The total score is capped at 100. NonePreset leaves them empty.
     */
    public function assess(SuspiciousLoginAttempt $attempt, ?Preset $preset = null): SuspiciousLoginAttempt
    {
        $preset ??= $this->preset($attempt);

        if ($preset instanceof NonePreset) {
            $attempt->RiskScore = 0;
            $attempt->RiskLevel = null;
            $attempt->setReasonsList(null);

            return $attempt;
        }

        $score = 0;
        $reasons = [];

        foreach ($preset->checks() as $check) {
            $result = $check->evaluate($attempt);

            if (!$result->suspicious) {
                continue;
            }

            $score += $result->score;
            $reasons[] = [
                'check' => $result->check,
                'score' => $result->score,
                'reason' => $result->reason,
            ];
        }

        $score = min($score, 100);

        $attempt->RiskScore = $score;
        $attempt->RiskLevel = $preset->riskLevel($score)->value;
        $attempt->setReasonsList($reasons);

        return $attempt;
    }

    public function locate(string $ip): ?Location
    {
        if (!$this->isPublicIp($ip) || !$this->GeolocationDriver) {
            return null;
        }

        $key = 'location' . md5($ip);
        $cached = $this->Cache?->get($key);

        if (is_array($cached) && isset($cached['countryCode'])) {
            /** @var array{countryCode: string, city: ?string, latitude: ?float, longitude: ?float} $cached */
            return Location::fromArray($cached);
        }

        $location = $this->GeolocationDriver->locate($ip);

        if ($location) {
            $this->Cache?->set($key, $location->toArray(), static::config()->get('geolocation_cache_ttl'));
        }

        return $location;
    }

    public function ipReputation(string $ip): IpReputation
    {
        if (!$this->isPublicIp($ip) || !$this->IpReputationDriver) {
            return new IpReputation();
        }

        $key = 'reputation' . md5($ip);
        $cached = $this->Cache?->get($key);

        if (is_array($cached)) {
            return new IpReputation($cached['isTor'], $cached['abuseScore'], isVpn: $cached['isVpn'] ?? null);
        }

        $reputation = $this->IpReputationDriver->check($ip);

        if ($reputation->lookupFailed) {
            return $reputation;
        }

        $this->Cache?->set(
            $key,
            ['isTor' => $reputation->isTor, 'abuseScore' => $reputation->abuseScore, 'isVpn' => $reputation->isVpn],
            static::config()->get('ip_reputation_cache_ttl')
        );

        return $reputation;
    }

    /**
     * Creates a one-time "this wasn't me" link for the attempt. Only a hash of the token is stored.
     */
    public function createReportLink(SuspiciousLoginAttempt $attempt): ?string
    {
        if (!static::config()->get('enable_report_link') || !$attempt->isInDB()) {
            return null;
        }

        $token = bin2hex(random_bytes(32));
        $attempt->ReportTokenHash = hash('sha256', $token);
        $attempt->write();

        $link = Director::absoluteURL(Controller::join_links('suspicious-login', 'report', $attempt->ID, $token));

        return is_string($link) ? $link : null;
    }

    public function sendMemberEmail(SuspiciousLoginAttempt $attempt, ?string $reportLink = null): bool
    {
        $member = $attempt->Member();

        if (!$member->exists() || !$member->Email) {
            return false;
        }

        $email = Email::create()
            ->setTo($member->Email)
            ->setSubject(_t(
                __CLASS__ . '.EMAIL_SUBJECT',
                'Suspicious login to your {site} account',
                ['site' => $this->siteName()]
            ))
            ->setHTMLTemplate('KhalsaJio\\SuspiciousLogin\\Email\\SuspiciousLoginEmail')
            ->setData($this->emailData($attempt, $reportLink));

        $this->extend('updateSuspiciousLoginEmail', $email, $attempt);

        try {
            $email->send();
        } catch (TransportExceptionInterface $e) {
            Injector::inst()->get(LoggerInterface::class)->error(
                'Could not send suspicious login email: ' . $e->getMessage()
            );

            return false;
        }

        return true;
    }

    public function emailData(SuspiciousLoginAttempt $attempt, ?string $reportLink = null): ArrayData
    {
        return ArrayData::create([
            'Attempt' => $attempt,
            'Member' => $attempt->Member(),
            'Place' => $attempt->getPlaceLabel() ?: _t(__CLASS__ . '.UNKNOWN', 'Unknown'),
            'Device' => $attempt->UserAgent ?: _t(__CLASS__ . '.UNKNOWN', 'Unknown'),
            'Reasons' => ArrayList::create(array_map(
                ArrayData::create(...),
                $attempt->getReasonsList()
            )),
            'ReportLink' => $reportLink,
            'SiteName' => $this->siteName(),
        ]);
    }

    /**
     * @param array<string, mixed> $properties
     */
    protected function newAttempt(
        HTTPRequest $request,
        ?Member $member,
        bool $successful,
        array $properties,
    ): SuspiciousLoginAttempt {
        // extend() passes every argument by reference, so hand extensions copies of the request and member
        $hookRequest = $request;
        $hookMember = $member;
        $this->extend('updateAttemptProperties', $properties, $hookRequest, $hookMember);
        /** @var array<string, mixed> $properties */

        $attempt = SuspiciousLoginAttempt::create();
        $attempt->Created = DBDatetime::now()->Rfc2822();
        $attempt->Successful = $successful;
        $attempt->Blocked = false;
        $attempt->IPAddress = $request->getIP() ?: null;
        $attempt->UserAgent = $this->prepareForStorage($request->getHeader('User-Agent'), 65535);
        $attempt->DeviceFingerprint = $this->fingerprint($request);
        $attempt->setPropertiesList($properties);

        if ($member?->exists()) {
            $attempt->MemberID = $member->ID;
        }

        return $attempt;
    }

    protected function fingerprint(HTTPRequest $request): ?string
    {
        if (!$this->DeviceFingerprinter) {
            return null;
        }

        try {
            return $this->DeviceFingerprinter->fingerprint($request);
        } catch (Throwable $e) {
            Injector::inst()->get(LoggerInterface::class)->warning(
                'Could not fingerprint device for login: ' . $e->getMessage()
            );

            return null;
        }
    }

    protected function fillLocation(SuspiciousLoginAttempt $attempt, Preset $preset, HTTPRequest $request): void
    {
        if ($preset instanceof NonePreset) {
            return;
        }

        $location = $this->locate((string) $request->getIP());

        if ($location) {
            $attempt->setLocation($location);
        }
    }

    protected function prepareForStorage(?string $value, int $maxBytes): ?string
    {
        if ($value === null) {
            return null;
        }

        return mb_strcut(str_replace("\0", '?', mb_scrub($value, 'UTF-8')), 0, $maxBytes, 'UTF-8');
    }

    protected function isPublicIp(string $ip): bool
    {
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    protected function siteName(): string
    {
        if (class_exists(SiteConfig::class)) {
            return (string) SiteConfig::current_site_config()->Title;
        }

        return (string) parse_url(Director::absoluteBaseURL(), PHP_URL_HOST);
    }
}
