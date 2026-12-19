# Presets

A preset lists the checks to run, how much each weighs, and which actions run at each risk level.

## Built-in presets

| Preset | Checks | Medium risk | High risk |
|---|---|---|---|
| `DefaultPreset` | New device, new IP, new country, impossible travel, failed attempts, credential stuffing, user agent, allowed countries | Email member | Email member |
| `MonitorOnlyPreset` | Same as default | Nothing | Nothing |
| `NonePreset` | None. Records the login without a location lookup or score | | |

Choose one in YAML:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  preset: KhalsaJio\SuspiciousLogin\Presets\MonitorOnlyPreset
```

## Writing your own preset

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
```

Only the actions for the matching level run. Put `BlockLoginAction` last: it ends the request, so actions after it don't run.

To build on the default checks, extend `DefaultPreset` and call `parent::checks()`.

## Risk thresholds

Scores of 40 or more are medium risk, 70 or more high. Change them for every preset:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  risk_thresholds:
    medium: 30
    high: 60
```

Or for one preset:

```php
class StrictPreset extends Preset
{
    protected ?int $mediumRiskThreshold = 30;
    protected ?int $highRiskThreshold = 60;
}
```

## Choosing a preset per login

Add an extension to the service and implement `updatePresetClass`. The attempt has the member, IP and properties, but no location yet.

```php
namespace App\Security;

use KhalsaJio\SuspiciousLogin\Model\SuspiciousLoginAttempt;
use KhalsaJio\SuspiciousLogin\Presets\NonePreset;
use SilverStripe\Core\Extension;

class PresetPerMemberExtension extends Extension
{
    protected function updatePresetClass(string &$presetClass, SuspiciousLoginAttempt $attempt): void
    {
        $member = $attempt->Member();

        if ($member->inGroup('administrators')) {
            $presetClass = StrictPreset::class;
        } elseif ($member->inGroup('service-accounts')) {
            $presetClass = NonePreset::class;
        }
    }
}
```

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  extensions:
    - App\Security\PresetPerMemberExtension
```
