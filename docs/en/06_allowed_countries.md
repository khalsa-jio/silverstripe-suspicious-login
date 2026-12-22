# Allowed countries

Some members legitimately log in from several countries: staff in regional offices, contractors, people who travel. Allowed countries tell the module which countries are normal for a member, and which aren't allowed at all.

## Per member

1. In the CMS, open **Security** and edit the member.
2. Go to the **Login security** tab.
3. Enter two-letter country codes in **Allowed login countries**, for example `NZ, AU, IN`.
4. Save.

Codes are tidied on save: upper case, comma separated, duplicates removed. Anything that isn't an ISO 3166-1 alpha-2 code is rejected, including `UK` (use `GB`) and country names. The same tab shows the member's login history.

![Login security tab on a member, with the allowed login countries field and login history](_images/member-login-security.png)

### Who can change it

- **Administrators** can change anyone's, including their own.
- Members of a group with the **Change other members' allowed login countries** permission can change other members' lists, but not their own. This stops someone lifting their own restriction, or an attacker doing it from a stolen session.
- Members with only **View login attempts and their risk scores** see the list read-only.

The rule is checked on save as well as in the form. Code running without a logged-in user, such as a task or an import, can always set it. See [CMS permissions](08_cms.md#permissions) to set up a group.

## Site-wide default

Members whose own field is empty use the site-wide list:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  allowed_countries: [NZ, AU]
```

Leave both empty to allow every country.

## What it changes

For a login from a country in the member's list:

- `NewCountryCheck` and `MultipleCountriesCheck` don't flag it, even the first time.

For a login from any other country:

- `CountryCheck` flags it (+50 in `DefaultPreset`). With `DefaultPreset` that alone is medium risk, so the member gets an email.

## Blocking other countries

`DefaultPreset` never blocks. To refuse logins from outside the allowed list, give `CountryCheck` a score at or above the high threshold and add `BlockLoginAction` for high risk:

```php
public function checks(): array
{
    return [
        // other checks
        CountryCheck::new()->score(70),
    ];
}

public function onHighRisk(): Action|array
{
    return [NotifyAdminsAction::new(), BlockLoginAction::new()];
}
```

See [Presets](04_presets.md#writing-your-own-preset) for a full example.

## Limits

- Countries come from IP geolocation. A VPN or proxy shows the country of its exit server.
- When the country can't be found (a private IP, a failed lookup, or `NullDriver`), `CountryCheck` passes. If allowed countries are a hard requirement, use a reliable [geolocation driver](07_drivers.md#geolocation) such as a local MaxMind database.
