# Configuration reference

## Service

Defaults shown.

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  # Turn recording and scoring off completely
  enabled: true

  # Preset class. See 04_presets.md
  preset: KhalsaJio\SuspiciousLogin\Presets\DefaultPreset

  # Countries allowed for members with an empty "Allowed login countries" field. Empty allows all
  allowed_countries: []

  # Score at which a login becomes medium or high risk
  risk_thresholds:
    medium: 40
    high: 70

  # Seconds to cache lookups
  geolocation_cache_ttl: 604800   # one week
  ip_reputation_cache_ttl: 86400  # one day

  # Send member emails with a queued job. Only used when symbiote/silverstripe-queuedjobs is installed
  queue_emails: true

  # Recipients for NotifyAdminsAction without ->to()
  admin_notification_emails: []

  # Days to keep login attempts. 0 keeps them forever
  prune_after_days: 90

  # "This wasn't me" link in the member email
  enable_report_link: true
  report_link_lifetime_days: 7

  # What confirming "this wasn't me" does
  on_report:
    lock_account_minutes: 1440        # 0 to not lock
    revoke_remember_me_tokens: true
    revoke_sessions: true             # needs silverstripe/session-manager
    send_password_reset: true
```

## Drivers

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver:
    class: KhalsaJio\SuspiciousLogin\Geolocation\IpinfoDriver
  KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver:
    class: KhalsaJio\SuspiciousLogin\IpReputation\NullDriver
  KhalsaJio\SuspiciousLogin\Fingerprinters\DeviceFingerprinter:
    class: KhalsaJio\SuspiciousLogin\Fingerprinters\CookieFingerprinter

KhalsaJio\SuspiciousLogin\Fingerprinters\CookieFingerprinter:
  cookie_name: suspicious_login_device
  cookie_lifetime_days: 365

KhalsaJio\SuspiciousLogin\IpReputation\TorDriver:
  exit_node_list_url: 'https://check.torproject.org/torbulkexitlist'
  list_cache_ttl: 3600
```

## Confirmation page

```yaml
KhalsaJio\SuspiciousLogin\Control\ReportLoginController:
  # Stylesheet for the "this wasn't me" page. Empty string loads none
  stylesheet: 'khalsa-jio/silverstripe-suspicious-login: client/css/report.css'
```

## Environment variables

| Variable | Used by | Required |
|---|---|---|
| `SUSPICIOUS_LOGIN_HASH_KEY` | Hashing typed emails on failed logins | Recommended. See [Privacy](09_privacy_and_retention.md#typed-email-or-username) |
| `IPINFO_TOKEN` | `IpinfoDriver` | No |
| `MAXMIND_DATABASE_PATH` | `MaxmindDriver` | With that driver |
| `ABUSEIPDB_KEY` | `AbuseIpDbDriver` | With that driver |
| `VPNDETECTION_API_KEY` | `VpnDetectionDriver` | No, but its VPN flag needs it |
| `SS_TRUSTED_PROXY_IPS` | Silverstripe core: client IP behind a proxy | Behind a proxy |

## Cache

Lookups use the `Psr\SimpleCache\CacheInterface.SuspiciousLogin` cache. Point it at Redis or another backend the usual Silverstripe way.

## Tasks and jobs

| Name | What it does |
|---|---|
| `tasks:suspicious-login-prune` | Deletes attempts older than `prune_after_days`. `--days` overrides it |
| `PruneSuspiciousLoginAttemptsJob` | Same, daily. Queued by `dev/build` when queuedjobs is installed |
| `SendSuspiciousLoginEmailJob` | Sends a member email when `queue_emails` is on |
