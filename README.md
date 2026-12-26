# Silverstripe Suspicious Login

Detect suspicious logins in your Silverstripe CMS site and decide what happens next.

Every successful login gets a risk score based on the device, IP address, location and login history. Depending on the score, the module can email the member, email your security team, block the login or run your own actions.

https://github.com/user-attachments/assets/3395f7a7-ff59-4c49-ae2f-a7256f810be2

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

Add a long random `SUSPICIOUS_LOGIN_HASH_KEY` to your `.env`. That's it: the module hooks into Silverstripe's own login events, so it works with the default login form, the CMS login, silverstripe/mfa and SSO modules without changes.

Out of the box, every login is scored and the member is emailed about medium and high risk logins, with a **"This wasn't me"** link that locks the account and sends a password reset. Nothing is blocked until you choose a preset that blocks. For an existing site, start with `MonitorOnlyPreset` to review scores first. See [Getting started](docs/en/01_getting_started.md).

![Login attempts admin](docs/en/_images/login-attempts.png)

## Features

- 11 checks: new device, IP or country, allowed countries, impossible travel, multiple countries, failed attempts, credential stuffing, bot user agents, unusual time and IP reputation
- Presets to choose the checks, their weights and what happens at medium and high risk: email the member, email your security team, block the login, or your own action
- Per-member **allowed login countries** for teams spread across countries, with a site-wide default
- "This wasn't me" link: locks the account, ends remembered devices and sessions, sends a password reset
- CMS: a **Login attempts** admin and a **Login security** tab on each member
- Geolocation with ipinfo.io, the IP2Location.io API, a local MaxMind database or Cloudflare headers
- Stores little: typed emails are hashed, coordinates rounded, records deleted after 90 days
- Optional queued emails and daily pruning with queuedjobs

## Documentation

1. [Getting started](docs/en/01_getting_started.md)
2. [How it works](docs/en/02_how_it_works.md)
3. [Checks](docs/en/03_checks.md)
4. [Presets](docs/en/04_presets.md)
5. [Actions](docs/en/05_actions.md)
6. [Allowed countries](docs/en/06_allowed_countries.md)
7. [Drivers](docs/en/07_drivers.md)
8. [CMS](docs/en/08_cms.md)
9. [Privacy and retention](docs/en/09_privacy_and_retention.md)
10. [Extending](docs/en/10_extending.md)
11. [Configuration reference](docs/en/11_configuration.md)
12. [Troubleshooting](docs/en/12_troubleshooting.md)
13. [Development](docs/en/13_development.md)

## Credits

- Original Laravel package: [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) by [Freek Van der Herten](https://github.com/freekmurze) and [contributors](https://github.com/spatie/laravel-suspicious-login/graphs/contributors), MIT licensed.
- Silverstripe port: [khalsa-jio](https://github.com/khalsa-jio)

## License

MIT. See [LICENSE](LICENSE), which keeps Spatie's original copyright notice.
