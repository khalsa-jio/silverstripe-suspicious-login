# How it works

## Recording and scoring a login

1. A member logs in. Silverstripe calls `Member::onAfterMemberLoggedIn`, which the module hooks into.
2. A `SuspiciousLoginAttempt` is built with the IP address, user agent, device fingerprint and location.
3. Each check in the preset runs. A flagged check adds its score. The total is capped at 100.
4. The preset turns the score into a risk level: low, medium (40 or more) or high (70 or more).
5. The attempt is saved. For medium and high risk, the preset's actions for that level run.

Here's how a login from a new laptop in New York, to an account that always logs in from Auckland, is scored with `DefaultPreset`:

```
Login from a new device                  +25
Login from a new IP address (5.6.7.8)    +10
Login from a new country (US)            +30
                                         ----
Risk score                                65  → medium risk, the member gets an email
```

The reasons are stored with the attempt and shown in the email and the CMS.

## Trusted history

Most checks compare a login with the member's **trusted** logins: successful logins that weren't blocked and weren't reported as "this wasn't me". A blocked or reported login never makes a device, IP or country look familiar.

Checks that need history pass on a member's first login, because there's nothing to compare with.

A risky login that wasn't blocked becomes trusted history too, unless the member reports it. That keeps a real traveller from being flagged on every login from a new place, but it means the "this wasn't me" link matters: if an attacker gets in and the member ignores the email, their location looks familiar next time. Use a preset with `BlockLoginAction` if high risk logins should never get through.

## Failed logins

Failed logins are recorded without a score, because `FailedAttemptsCheck` and `CredentialStuffingCheck` count them. Silverstripe only reports failed logins when lockout or login recording is on, which it is by default. See [Troubleshooting](12_troubleshooting.md#failed-logins-are-not-recorded).

The email or username typed into the form is stored only as a keyed hash. See [Privacy and retention](09_privacy_and_retention.md).

## Logins that are not recorded

- Logins restored from a "Keep me signed in" cookie. Silverstripe doesn't call the login hook for them.
- Logins your code skips with the `updateShouldRecord` [hook](10_extending.md#extension-hooks), for example "log in as" tools.
- Everything, when `enabled` is false.

## Recording never breaks a login

If a location lookup, a check or an email fails, the error is logged and the member is logged in as normal. Only `BlockLoginAction` stops a login.
