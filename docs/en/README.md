# Documentation

- [How a login is scored](#how-a-login-is-scored)
- [Available checks](#available-checks)
- [Presets](#presets)
- [Actions](#actions)
- [The "this wasn't me" link](#the-this-wasnt-me-link)
- [Geolocation](#geolocation)
- [IP reputation](#ip-reputation)
- [Device fingerprints](#device-fingerprints)
- [Extension hooks](#extension-hooks)
- [Recording logins manually](#recording-logins-manually)
- [CMS](#cms)
- [Pruning old records](#pruning-old-records)
- [Configuration reference](#configuration-reference)
- [Things to know](#things-to-know)

## How a login is scored

1. A member logs in. Silverstripe calls `Member::onAfterMemberLoggedIn`, which the module hooks into.
2. A `SuspiciousLoginAttempt` is built with the IP address, user agent, device fingerprint and location.
3. Each check in the preset runs. A flagged check adds its score. The total is capped at 100.
4. The preset turns the score into a risk level: low, medium (40+) or high (70+).
5. The attempt is saved. For medium and high risk, the preset's actions for that level run.

Failed logins are recorded too (unscored), because several checks look at recent failures.

Recording never breaks a login: if a lookup or check throws, the error is logged and the member is logged in. Only `BlockLoginAction` stops a login.

## Available checks

All checks have a fluent `score()` method. Checks that need history skip a member's first login.

| Check | Flags | Default score | Options |
|---|---|---|---|
| `NewDeviceCheck` | Device fingerprint never seen on a trusted login | 25 | |
| `NewIpCheck` | IP never seen on a trusted login | 10 | |
| `NewCountryCheck` | Country never seen on a trusted login, unless allowed for the member | 30 | |
| `CountryCheck` | Country outside the allowed list, or in the blocked list | 50 | `onlyAllow([...])`, `block([...])` |
| `ImpossibleTravelCheck` | Travel from the previous login faster than a plane | 60 | `maxSpeedInKilometersPerHour(900)`, `minimumDistanceInKilometers(300)` |
| `MultipleCountriesCheck` | Trusted login from another country recently, unless allowed for the member | 40 | `withinMinutes(60)` |
| `FailedAttemptsCheck` | Many failed logins for the member recently | 30 | `threshold(5)`, `withinMinutes(15)` |
| `CredentialStuffingCheck` | The IP recently failed to log in to many accounts | 40 | `threshold(5)`, `withinMinutes(60)` |
| `SuspiciousUserAgentCheck` | Missing user agent, or curl, python-requests, headless browsers and similar | 20 | `patterns([...])` |
| `UnusualTimeCheck` | An hour of day the member never logs in at | 15 | `minimumLogins(10)`, `toleranceInHours(2)`, `timezone('Pacific/Auckland')` |
| `IpReputationCheck` | Tor exit nodes and IPs reported for abuse | 50 | `allowTor()`, `minimumAbuseScore(50)` |

A "trusted" login is a successful one that wasn't blocked or reported as "not me".

`CountryCheck` without `onlyAllow()` uses the member's **Allowed login countries** field, or `allowed_countries` config when the field is empty. With neither set, it allows every country.

### Writing your own check

```php
use KhalsaJio\SuspiciousLogin\Checks\Check;
use KhalsaJio\SuspiciousLogin\Checks\CheckResult;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class AdminFromOutsideOfficeCheck extends Check
{
    protected int $score = 40;

    public function evaluate(SuspiciousLoginAttempt $attempt): CheckResult
    {
        if (!$attempt->Member()->inGroup('administrators')) {
            return $this->pass();
        }

        if (str_starts_with((string) $attempt->IPAddress, '203.0.113.')) {
            return $this->pass();
        }

        return $this->flag('Administrator login from outside the office network');
    }
}
```

Use `$attempt->history()` to query the member's earlier attempts, and the static helpers `SuspiciousLoginAttempt::trusted($list)`, `::failed($list)` and `::since($list, $timestamp)` to narrow it.

## Presets

| Preset | Checks | Medium risk | High risk |
|---|---|---|---|
| `DefaultPreset` | New device, IP, country, impossible travel, failed attempts, credential stuffing, user agent, allowed countries | Email member | Email member |
| `MonitorOnlyPreset` | Same as default | Nothing | Nothing |
| `NonePreset` | None. Records the login without location lookup or scoring | | |

Set thresholds for a single preset with `protected ?int $mediumRiskThreshold` and `protected ?int $highRiskThreshold`.

### Choosing a preset per login

Add an extension to the service and implement `updatePresetClass`. The attempt has the member, IP and properties, but no location yet.

```php
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\Presets\NonePreset;
use SilverStripe\Core\Extension;

class PresetPerMemberExtension extends Extension
{
    protected function updatePresetClass(string &$presetClass, SuspiciousLoginAttempt $attempt): void
    {
        $member = $attempt->Member();

        if ($member->inGroup('administrators')) {
            $presetClass = StrictPreset::class;
        } elseif ($member->SkipLoginChecks) {
            $presetClass = NonePreset::class;
        }
    }
}
```

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  extensions:
    - App\Security\PresetPerMemberExtension
```

## Actions

| Action | What it does |
|---|---|
| `NotifyUserAction` | Emails the member, with the "this wasn't me" link |
| `NotifyAdminsAction` | Emails `admin_notification_emails`, `->to([...])` addresses, or members of `->toGroup('code')` |
| `BlockLoginAction` | Marks the attempt blocked, logs the member out and redirects to the login form with a message. `->message('...')` changes the text |

To change how a block responds, extend `BlockLoginAction` and override `respond()`.

### Writing your own action

```php
use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class PostToSlackAction extends Action
{
    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        // $attempt->Member(), $attempt->RiskScore, $attempt->getReasonsList() ...
    }
}
```

`Action::new()` and `Check::new()` create the class through the Injector, so you can replace them or inject dependencies with YAML.

## The "this wasn't me" link

`NotifyUserAction` adds a one-time link to the email. It is valid for `report_link_lifetime_days` (7). Only a SHA-256 hash of the token is stored.

Opening the link shows a confirmation page. Nothing changes until the member presses the button, so link scanners in email clients can't trigger it. On confirmation, depending on `on_report`:

- The attempt is marked reported, so it no longer counts as trusted history.
- The account is locked for `lock_account_minutes` (1440). Setting a new password unlocks it.
- Remember-me tokens for the member are deleted.
- With silverstripe/session-manager installed, the member's sessions are revoked.
- A password reset email is sent.
- The `onSuspiciousLoginReported` hook runs.

Turn the link off with `enable_report_link: false`.

## Geolocation

Choose the driver with the Injector:

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver:
    class: KhalsaJio\SuspiciousLogin\Geolocation\MaxmindDriver
```

| Driver | Notes |
|---|---|
| `IpinfoDriver` (default) | Sends public IPs to ipinfo.io. Optional `IPINFO_TOKEN` env var |
| `CloudflareDriver` | Reads `CF-IPCountry` and the visitor location headers. Only use it when all traffic goes through Cloudflare, otherwise clients can send these headers themselves |
| `MaxmindDriver` | Local GeoLite2/GeoIP2 City database. Needs `composer require geoip2/geoip2` and `MAXMIND_DATABASE_PATH` |
| `NullDriver` | No lookups. Location based checks pass |

Private and reserved IPs are never looked up. Implement `GeolocationDriver` to use another service.

## IP reputation

Only used by `IpReputationCheck`, which isn't in the default preset.

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver:
    class: KhalsaJio\SuspiciousLogin\IpReputation\AbuseIpDbDriver
```

| Driver | Notes |
|---|---|
| `NullDriver` (default) | Nothing is flagged |
| `TorDriver` | Downloads the Tor Project exit node list, cached for an hour |
| `AbuseIpDbDriver` | Needs `ABUSEIPDB_KEY` |

## Device fingerprints

`CookieFingerprinter` (default) sets a random ID in an HTTP-only, SameSite=Lax cookie for a year and stores a SHA-256 hash of it. It tells apart browsers with the same user agent. Clearing cookies looks like a new device.

`UserAgentFingerprinter` hashes the user agent without version numbers. Use it for stateless logins:

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Fingerprinters\DeviceFingerprinter:
    class: KhalsaJio\SuspiciousLogin\Fingerprinters\UserAgentFingerprinter
```

## Extension hooks

Add an extension to `KhalsaJio\SuspiciousLogin\SuspiciousLogin`:

| Hook | When |
|---|---|
| `updateShouldRecord(bool &$shouldRecord, Member $member, HTTPRequest $request)` | Before recording a successful login. Set false to skip, for example for "log in as" tools |
| `updateAttemptProperties(array &$properties, HTTPRequest $request, ?Member $member)` | Add custom data, stored as JSON. Read it with `$attempt->getProperty('tenant.id')` |
| `updatePresetClass(string &$presetClass, SuspiciousLoginAttempt $attempt)` | Choose the preset per login |
| `onLoginAttemptRecorded(SuspiciousLoginAttempt $attempt)` | Every saved attempt, successful or failed |
| `onSuspiciousLoginDetected(SuspiciousLoginAttempt $attempt)` | Medium or high risk, before actions run |
| `onSuspiciousLoginBlocked(SuspiciousLoginAttempt $attempt)` | `BlockLoginAction` ran |
| `onSuspiciousLoginReported(SuspiciousLoginAttempt $attempt)` | The member confirmed "this wasn't me" |
| `updateSuspiciousLoginEmail(Email $email, SuspiciousLoginAttempt $attempt)` | Change the member email |
| `updateAdminNotificationEmail(Email $email, SuspiciousLoginAttempt $attempt)` | Change the admin email |

Override the email templates in your theme at `templates/KhalsaJio/SuspiciousLogin/Email/SuspiciousLoginEmail.ss` and `AdminNotificationEmail.ss`.

## Recording logins manually

For custom login flows that don't go through `IdentityStore::logIn()`:

```php
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

$service = SuspiciousLogin::singleton();

$attempt = $service->recordSuccessfulLogin($member, $request, ['source' => 'api']);
$service->recordFailedLogin($member, 'member@example.com', $request);

// Score without saving, calling hooks or running actions
$attempt = $service->assessLogin($member, $request);
```

## CMS

- **Login attempts** (`/admin/login-attempts`): read-only list of all attempts, filterable by IP, country, risk level and result. Needs the "View login attempts and their risk scores" permission. Only admins can delete.
- **Security > member > Login security**: the member's allowed login countries and their login history. Shown to members with the same permission.

## Pruning old records

```bash
vendor/bin/sake tasks:suspicious-login-prune
vendor/bin/sake tasks:suspicious-login-prune --days=90
```

Deletes attempts older than `prune_after_days` (365). Run it from cron. Deleting a member deletes their attempts.

## Configuration reference

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  enabled: true
  preset: KhalsaJio\SuspiciousLogin\Presets\DefaultPreset
  allowed_countries: []
  risk_thresholds:
    medium: 40
    high: 70
  geolocation_cache_ttl: 604800
  ip_reputation_cache_ttl: 86400
  queue_emails: true            # only used when symbiote/silverstripe-queuedjobs is installed
  admin_notification_emails: []
  prune_after_days: 365
  enable_report_link: true
  report_link_lifetime_days: 7
  on_report:
    lock_account_minutes: 1440
    revoke_remember_me_tokens: true
    revoke_sessions: true
    send_password_reset: true

KhalsaJio\SuspiciousLogin\Fingerprinters\CookieFingerprinter:
  cookie_name: suspicious_login_device
  cookie_lifetime_days: 365
```

## Things to know

- **Failed logins** are only recorded when Silverstripe calls its failure hooks. It does that when `Member.lock_out_after_incorrect_logins` (default 10) or `Security.login_recording` is enabled. If you set both to off, `FailedAttemptsCheck` and `CredentialStuffingCheck` have nothing to count.
- **Behind a proxy or load balancer**, configure `TrustedProxyMiddleware` / `SS_TRUSTED_PROXY_IPS` so `HTTPRequest::getIP()` returns the client IP. Otherwise every login looks like it comes from the proxy.
- **Existing sessions** of an attacker are only ended by the "this wasn't me" flow when silverstripe/session-manager is installed. Without it, locking the account and resetting the password stops new logins but not a session that is already open.
- **Privacy**: the default `IpinfoDriver` sends login IP addresses to ipinfo.io. Use `MaxmindDriver`, `CloudflareDriver` or `NullDriver` if that isn't acceptable.
