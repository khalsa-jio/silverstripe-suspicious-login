# Getting started

## Requirements

- Silverstripe CMS 6
- PHP 8.3 or later

Optional:

- [symbiote/silverstripe-queuedjobs](https://github.com/symbiote/silverstripe-queuedjobs) sends emails outside the login request and prunes old records daily.
- [silverstripe/session-manager](https://github.com/silverstripe/silverstripe-session-manager) lets the "this wasn't me" link end the attacker's open sessions.
- [geoip2/geoip2](https://github.com/maxmind/GeoIP2-php) for local geolocation with `MaxmindDriver`.

## Installation

```bash
composer require khalsa-jio/silverstripe-suspicious-login
vendor/bin/sake db:build --flush
```

Then add to your `.env`:

```bash
# Long random string. Failed logins store the typed email only as a hash keyed with this.
SUSPICIOUS_LOGIN_HASH_KEY="..."

# Optional: your own ipinfo.io token for higher limits
IPINFO_TOKEN="..."
```

Generate a key with `php -r 'echo bin2hex(random_bytes(32)), "\n";'`.

## What happens out of the box

The module hooks into Silverstripe's own login events, so it works with the default login form, the CMS login, silverstripe/mfa and SSO modules without changes.

- Every successful login is recorded and scored with `DefaultPreset`.
- Medium and high risk logins email the member. Nothing is blocked. See what the email looks like in [Actions](05_actions.md#notifyuseraction).
- The email has a **"This wasn't me"** link. It locks the account, signs it out of remembered devices and emails a password reset link.
- Failed logins are recorded, unscored, for the checks that count failures.
- Locations come from ipinfo.io. Lookups are cached for a week.
- Records older than 90 days are deleted.
- Admins get a **Login attempts** section in the CMS and a **Login security** tab on each member.

## Rolling out on an existing site

Start with `MonitorOnlyPreset`. It records and scores logins without emailing or blocking anyone:

```yaml
---
Name: app-suspicious-login
---
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  preset: KhalsaJio\SuspiciousLogin\Presets\MonitorOnlyPreset
```

Review the scores in **Login attempts** for a week or two. Members build up trusted history in that time, so they don't get a "new device" email on their first login after you switch on `DefaultPreset` or your own preset.

## Next steps

- If members work from several countries, set their [allowed countries](06_allowed_countries.md).
- To block risky logins or alert a security team, [write a preset](04_presets.md).
- If the site is behind a proxy or load balancer, read [Troubleshooting](12_troubleshooting.md#behind-a-proxy-or-load-balancer) first. Otherwise every login looks like it comes from the proxy.
