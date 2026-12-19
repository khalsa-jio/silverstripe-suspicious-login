# Silverstripe Suspicious Login

Scores every login to a Silverstripe CMS 6 site by how unusual it is for that member, then emails the member, emails your security team, blocks the login or runs your own code.

## Guides

1. [Getting started](01_getting_started.md): install, what happens out of the box, rolling out on an existing site
2. [How it works](02_how_it_works.md): how a login is recorded and scored, trusted history, failed logins
3. [Checks](03_checks.md): every built-in check, its options, and writing your own
4. [Presets](04_presets.md): built-in presets, writing your own, risk thresholds, choosing a preset per login
5. [Actions](05_actions.md): emailing, blocking, the "this wasn't me" link, writing your own
6. [Allowed countries](06_allowed_countries.md): restricting members to the countries they work from
7. [Drivers](07_drivers.md): geolocation, IP reputation and device fingerprints
8. [CMS](08_cms.md): the Login attempts admin, the member's Login security tab, permissions
9. [Privacy and retention](09_privacy_and_retention.md): what is stored, hashing, how long it is kept
10. [Extending](10_extending.md): extension hooks, recording logins manually, email templates
11. [Configuration reference](11_configuration.md): every config option and environment variable
12. [Troubleshooting](12_troubleshooting.md): proxies, MFA, failed login recording, testing locally
13. [Development](13_development.md): running the tests and linters

## Credit

This module is a port of [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) by [Spatie](https://spatie.be). The scoring model, checks, presets and drivers follow their design.
