# Actions

Actions run when a login is medium or high risk, in the order the [preset](04_presets.md) lists them. If one fails, for example because the mail server is down, the error is logged and the next one still runs.

## Built-in actions

| Action | What it does |
|---|---|
| `NotifyUserAction` | Emails the member, with the "this wasn't me" link |
| `NotifyAdminsAction` | Emails a security contact or group |
| `BlockLoginAction` | Refuses the login |

### NotifyUserAction

Emails the member what was unusual about the login: time, location, device, IP address and the reasons. With queuedjobs installed and `queue_emails` on (the default), the email is sent by a queued job so the login isn't slowed down.

![Suspicious login email to the member, with a "This wasn't me" button](_images/member-email.png)

### NotifyAdminsAction

Sends to the addresses given with `to()`, or the `admin_notification_emails` config when none are given, plus the members of the group passed to `toGroup()`:

```php
NotifyAdminsAction::new();                                 // admin_notification_emails
NotifyAdminsAction::new()->to(['security@example.com']);   // only this address
NotifyAdminsAction::new()->toGroup('administrators');      // admin_notification_emails and the group's members
```

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  admin_notification_emails:
    - security@example.com
```

![Suspicious login email to the security team, with the member, risk, location and reasons](_images/admin-email.png)

### BlockLoginAction

Marks the attempt blocked, logs the member out and sends them back to the login form with a message:

![Login form showing "We blocked this login because it looked suspicious. Please contact support if this was you."](_images/login-blocked.png)

Change the message with `BlockLoginAction::new()->message('...')`. To respond differently, for example with JSON for an API, extend `BlockLoginAction` and override `respond()`.

Put it last in the list. It ends the request, so actions after it don't run.

## The "this wasn't me" link

`NotifyUserAction` adds a one-time link to the email, valid for `report_link_lifetime_days` (7). Only a SHA-256 hash of the token is stored.

Opening the link shows a confirmation page. Nothing changes until the member presses the button, so link scanners in email clients can't trigger it.

![Confirmation page asking the member to report the login as not theirs](_images/report-confirm.png)
 On confirmation, depending on the `on_report` config:

- The attempt is marked reported, so it no longer counts as trusted history.
- The account is locked for `lock_account_minutes` (1440, one day). Setting a new password unlocks it.
- "Keep me signed in" tokens for the member are deleted.
- With silverstripe/session-manager installed, the member's sessions are ended, including the attacker's.
- A password reset email is sent.
- The `onSuspiciousLoginReported` [hook](10_extending.md#extension-hooks) runs.

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  report_link_lifetime_days: 3
  on_report:
    lock_account_minutes: 60
    revoke_remember_me_tokens: true
    revoke_sessions: true
    send_password_reset: true
```

Turn the link off with `enable_report_link: false`.

## Writing your own action

```php
namespace App\Security;

use KhalsaJio\SuspiciousLogin\Actions\Action;
use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;

class PostToSlackAction extends Action
{
    public function execute(SuspiciousLoginAttempt $attempt): void
    {
        $text = sprintf(
            'Suspicious login for %s from %s (score %d): %s',
            $attempt->Member()->Email,
            $attempt->getPlaceLabel(),
            $attempt->RiskScore,
            implode(', ', array_column($attempt->getReasonsList(), 'reason'))
        );

        // send $text to your Slack webhook
    }
}
```

`Action::new()` creates the action through the Injector, so you can inject dependencies such as an HTTP client with YAML.
