# Silverstripe Suspicious Login

Detect suspicious logins in your Silverstripe CMS site and decide what happens next.

Every successful login gets a risk score based on the device, IP address, location and login history. Depending on the score, the module can email the member, email your security team, block the login or run your own actions.

Here's how a login from a new laptop in New York, to an account that always logs in from Auckland, is scored with `DefaultPreset`:

```
Login from a new device                  +25
Login from a new IP address (5.6.7.8)    +10
Login from a new country (US)            +30
                                         ----
Risk score                                65  → medium risk, the member gets an email
```

> This module is a Silverstripe port of [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) by [Spatie](https://spatie.be). The scoring model, checks, presets and drivers follow their design. All credit for the original idea and approach goes to Freek Van der Herten and the Spatie team. If it helps you, consider [supporting Spatie](https://spatie.be/open-source/support-us).

## Requirements

- Silverstripe CMS 6
- PHP 8.3 or later

## Installation

```bash
composer require khalsa-jio/silverstripe-suspicious-login
vendor/bin/sake db:build --flush
```

That's it. The module hooks into Silverstripe's own login events, so it works with the default login form, the CMS login, silverstripe/mfa and SSO modules without changes. Logins restored from a "remember me" cookie are not recorded.

Out of the box:

- `DefaultPreset` scores logins and emails the member on medium and high risk. It never blocks.
- The `ipinfo.io` geolocation driver looks up public IP addresses without an API token. Lookups are cached for a week. Set `IPINFO_TOKEN` to use your own account, or [switch drivers](docs/en/README.md#geolocation).
- The email includes a **"This wasn't me"** link. It locks the account, signs it out of remembered devices and emails a password reset link.
- Admins see a **Login security** tab on each member, and a **Login attempts** section in the CMS.

For an existing site, start with `MonitorOnlyPreset`. It records scores without emailing or blocking anyone, so you can review results first:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  preset: KhalsaJio\SuspiciousLogin\Presets\MonitorOnlyPreset
```

## Allowed countries

Some members legitimately log in from several countries. Admins can list the countries a member is expected to log in from in **Security > member > Login security > Allowed login countries** (for example `NZ, AU, IN`).

- Logins from a listed country are not flagged as a new country or as multiple countries.
- Logins from any other country are flagged by `CountryCheck` (+50).
- A site-wide default applies to members whose own field is empty:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  allowed_countries: [NZ, AU]
```

Leave both empty to allow every country. To block rather than notify, use a preset with `BlockLoginAction` on high risk (see below).

## Presets

A preset lists the checks to run, how much each weighs, and which actions run at each risk level.

```php
namespace App\Security;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Actions\BlockLoginAction;
use KhalsaJio\SuspiciousLogin\Actions\NotifyAdminsAction;
use KhalsaJio\SuspiciousLogin\Actions\NotifyUserAction;
use KhalsaJio\SuspiciousLogin\Checks\CountryCheck;
use KhalsaJio\SuspiciousLogin\Checks\ImpossibleTravelCheck;
use KhalsaJio\SuspiciousLogin\Checks\NewDeviceCheck;
use KhalsaJio\SuspiciousLogin\Presets\Preset;

class StrictPreset extends Preset
{
    public function checks(): array
    {
        return [
            NewDeviceCheck::new()->score(30),
            ImpossibleTravelCheck::new()->maxSpeedInKilometersPerHour(1000)->score(60),
            CountryCheck::new()->score(70),
        ];
    }

    public function onMediumRisk(): Action|array
    {
        return NotifyUserAction::new();
    }

    public function onHighRisk(): Action|array
    {
        return [
            NotifyUserAction::new(),
            NotifyAdminsAction::new()->toGroup('administrators'),
            BlockLoginAction::new(),
        ];
    }
}
```

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  preset: App\Security\StrictPreset
  risk_thresholds:
    medium: 40
    high: 70
```

Only the actions for the matching level run. List `BlockLoginAction` last: it logs the member out and sends them back to the login form with a message.

## Documentation

See [docs/en/README.md](docs/en/README.md) for every check, the drivers, writing your own checks and actions, extension hooks, choosing a preset per login and pruning old records.

## Testing

```bash
composer install
SS_DATABASE_CLASS=SQLite3Database SS_SQLITE_DATABASE_PATH=:memory: vendor/bin/phpunit
```

## Credits

- Original Laravel package: [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) by [Freek Van der Herten](https://github.com/freekmurze) and [contributors](https://github.com/spatie/laravel-suspicious-login/graphs/contributors), MIT licensed.
- Silverstripe port: [khalsa-jio](https://github.com/khalsa-jio)

## License

MIT. See [LICENSE](LICENSE), which keeps Spatie's original copyright notice.
