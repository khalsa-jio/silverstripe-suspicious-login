# Checks

A check looks at one thing about a login and either passes or flags it with a reason. A flagged check adds its score to the total.

## Built-in checks

Every check has a fluent `score()` method to change its weight.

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
| `IpReputationCheck` | Tor exit nodes, VPNs and IPs reported for abuse | 50 | `allowTor()`, `allowVpn()`, `minimumAbuseScore(50)` |

`DefaultPreset` uses all of them except `MultipleCountriesCheck`, `UnusualTimeCheck` and `IpReputationCheck`.

### Notes

- **`CountryCheck`** without `onlyAllow()` uses the member's [allowed countries](06_allowed_countries.md), or the site-wide `allowed_countries` when the member's field is empty. With neither set, it allows every country. `block()` always applies.
- **`ImpossibleTravelCheck`** ignores logins closer than `minimumDistanceInKilometers` to the previous one, because IP geolocation is only accurate to a city or region.
- **`IpReputationCheck`** needs an [IP reputation driver](07_drivers.md#ip-reputation). With the default `NullDriver` it never flags anything.
- Location checks pass when the location is unknown: private IPs, a failed lookup, or `NullDriver`.

## Writing your own check

Extend `Check` and return `$this->pass()` or `$this->flag('reason')`:

```php
namespace App\Security;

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

Then add it to your [preset](04_presets.md): `AdminFromOutsideOfficeCheck::new()`.

### Querying history

- `$attempt->history()`: the member's earlier attempts, excluding this one.
- `SuspiciousLoginAttempt::trusted($list)`: only trusted logins.
- `SuspiciousLoginAttempt::failed($list)`: only failed logins.
- `SuspiciousLoginAttempt::since($list, $timestamp)`: only attempts after a time.

```php
$recentFailures = SuspiciousLoginAttempt::since(
    SuspiciousLoginAttempt::failed($attempt->history()),
    $attempt->getCreatedTimestamp() - 3600
)->count();
```

The attempt also has `getLocation()`, `getProperty('dot.path')` for [custom properties](10_extending.md#extension-hooks), and the usual fields such as `IPAddress`, `UserAgent`, `CountryCode` and `DeviceFingerprint`.

`Check::new()` creates the check through the Injector, so you can inject dependencies or replace a built-in check with YAML.
