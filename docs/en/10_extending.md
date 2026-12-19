# Extending

## Extension hooks

Add an extension to the service:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  extensions:
    - App\Security\SuspiciousLoginExtension
```

| Hook | When |
|---|---|
| `updateShouldRecord(bool &$shouldRecord, Member $member, HTTPRequest $request)` | Before recording a successful login. Set false to skip it |
| `updateAttemptProperties(array &$properties, HTTPRequest $request, ?Member $member)` | Add custom data to an attempt, stored as JSON |
| `updatePresetClass(string &$presetClass, SuspiciousLoginAttempt $attempt)` | Choose the preset per login. See [Presets](04_presets.md#choosing-a-preset-per-login) |
| `onLoginAttemptRecorded(SuspiciousLoginAttempt $attempt)` | Every saved attempt, successful or failed |
| `onSuspiciousLoginDetected(SuspiciousLoginAttempt $attempt)` | Medium or high risk, before actions run |
| `onSuspiciousLoginBlocked(SuspiciousLoginAttempt $attempt)` | `BlockLoginAction` ran |
| `onSuspiciousLoginReported(SuspiciousLoginAttempt $attempt)` | The member confirmed "this wasn't me" |
| `updateSuspiciousLoginEmail(Email $email, SuspiciousLoginAttempt $attempt)` | Change the member email before it is sent |
| `updateAdminNotificationEmail(Email $email, SuspiciousLoginAttempt $attempt)` | Change the admin email before it is sent |

### Example

```php
namespace App\Security;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Core\Extension;
use SilverStripe\Security\Member;

class SuspiciousLoginExtension extends Extension
{
    // Don't record admins using your "log in as" tool
    protected function updateShouldRecord(bool &$shouldRecord, Member $member, HTTPRequest $request): void
    {
        if ($request->getSession()->get('App.ImpersonatorID')) {
            $shouldRecord = false;
        }
    }

    // Store which tenant the login was for. Read it back with $attempt->getProperty('tenant.id')
    protected function updateAttemptProperties(array &$properties, HTTPRequest $request, ?Member $member): void
    {
        $properties['tenant'] = ['id' => $request->getHeader('X-Tenant-ID')];
    }

    protected function onSuspiciousLoginBlocked(SuspiciousLoginAttempt $attempt): void
    {
        // raise an incident
    }
}
```

## Recording logins manually

Logins through `IdentityStore::logIn()` are recorded automatically. For custom flows that don't use it, such as API tokens:

```php
use KhalsaJio\SuspiciousLogin\SuspiciousLogin;

$service = SuspiciousLogin::singleton();

// Record and score, call hooks and run actions
$attempt = $service->recordSuccessfulLogin($member, $request, ['source' => 'api']);

// Record a failed login. $member is null for an unknown account
$service->recordFailedLogin($member, $typedEmail, $request);

// Score without saving, calling hooks or running actions
$attempt = $service->assessLogin($member, $request);
if ($attempt->isSuspicious()) {
    // ask for a second factor
}
```

The third argument of `recordSuccessfulLogin()` and fourth of `recordFailedLogin()` are custom properties.

## Email templates

Override the templates in your theme:

- `templates/KhalsaJio/SuspiciousLogin/Email/SuspiciousLoginEmail.ss`
- `templates/KhalsaJio/SuspiciousLogin/Email/AdminNotificationEmail.ss`
- `templates/KhalsaJio/SuspiciousLogin/Control/ReportLoginController.ss` (the "this wasn't me" confirmation page)

The emails use inline styles, because many email clients ignore stylesheets. The confirmation page loads `client/css/report.css`. Use your own stylesheet, or set it to an empty string and style the page from your theme:

```yaml
KhalsaJio\SuspiciousLogin\Control\ReportLoginController:
  stylesheet: 'themes/mytheme/css/report-login.css'
```

Text in the templates and the check reasons are translatable with `_t()` keys under `KhalsaJio\SuspiciousLogin`.

## Replacing classes

Checks, actions, drivers and the service are created through the Injector, so any of them can be replaced in YAML:

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Checks\NewIpCheck:
    class: App\Security\NewSubnetCheck
```
