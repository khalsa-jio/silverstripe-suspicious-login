# Changelog

## 1.0.0 (2026-12-22)

First release. A port of [spatie/laravel-suspicious-login](https://github.com/spatie/laravel-suspicious-login) to Silverstripe CMS 6.

Added on top of the Laravel package:

- "This wasn't me" link in the member email: locks the account, revokes remembered devices (and sessions when silverstripe/session-manager is installed) and emails a password reset link.
- Per-member "Allowed login countries" in the CMS, with a site-wide default in YAML.
- Login history tab on the member and a read-only "Login attempts" admin.
- `NotifyAdminsAction` to email a security contact or group.
- Optional queued sending with symbiote/silverstripe-queuedjobs.
- Separate permission to change members' allowed login countries. Only administrators can change their own, so members can't lift their own restriction.
- Stores less personal data: the typed email on failed logins is kept only as a keyed hash, coordinates are rounded to about 1 km, and attempts are deleted after 90 days by a daily queued job or the prune task.
