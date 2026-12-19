# Changelog

## Unreleased

First release. A port of [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) to Silverstripe CMS 6.

Added on top of the Laravel package:

- "This wasn't me" link in the member email: locks the account, revokes remembered devices (and sessions when silverstripe/session-manager is installed) and emails a password reset link.
- Per-member "Allowed login countries" in the CMS, with a site-wide default in YAML.
- Login history tab on the member and a read-only "Login attempts" admin.
- `NotifyAdminsAction` to email a security contact or group.
- Optional queued sending with symbiote/silverstripe-queuedjobs.
