# Privacy and retention

Login records are personal data: IP addresses, approximate locations and devices. The module stores as little as it can and deletes it after a set time.

## What is stored

| Data | Stored as | Why |
|---|---|---|
| Member | Link to the member | History and the CMS |
| Typed email or username (failed logins) | Keyed hash (`IdentifierHash`) | Credential stuffing check |
| IP address | Plain text | Comparing logins, investigating |
| User agent | Plain text | Bot check, investigating |
| Country and city | Plain text | Country checks |
| Coordinates | Rounded to 2 decimal places (about 1 km) | Impossible travel |
| Device fingerprint | SHA-256 hash | New device check |
| "This wasn't me" token | SHA-256 hash | Checking the link |
| Score, risk level, reasons | Plain text | The CMS and emails |

### Typed email or username

On a failed login, the value typed into the email field is stored only as an HMAC-SHA256 hash, lower-cased and trimmed first. The raw value is never stored, because people sometimes type their password into the email box. `CredentialStuffingCheck` only needs to know whether two values match. A failed login for a real member links to the member, so the CMS still shows who it was. For unknown accounts it shows nothing.

Set the key in your environment:

```bash
SUSPICIOUS_LOGIN_HASH_KEY="a long random string"
```

Without a key, anyone holding a copy of the database could hash a list of email addresses and look for matches. Changing the key makes older hashes stop matching, which only affects `CredentialStuffingCheck` for the minutes it looks back over (60 by default).

### IP addresses and user agents

These stay readable so checks can compare them and admins can investigate a login. Retention limits how long they're kept.

## Third parties

The default `IpinfoDriver` sends login IP addresses to ipinfo.io. If that isn't acceptable, use `MaxmindDriver` with a local database, `CloudflareDriver` if you're already behind Cloudflare, or `NullDriver`. See [Drivers](07_drivers.md#geolocation). Check your privacy policy covers whichever you choose.

`AbuseIpDbDriver` sends IP addresses to AbuseIPDB, `VpnDetectionDriver` sends them to VPNDetection ([terms](https://vpndetection.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-silverstripe-suspicious-login), [privacy](https://vpndetection.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-silverstripe-suspicious-login)), and `TorDriver` downloads a public list without sending anything.

## Retention

Login attempts are deleted after 90 days. Choose your own period:

```yaml
KhalsaJio\SuspiciousLogin\SuspiciousLogin:
  prune_after_days: 30   # 0 keeps them forever
```

Longer periods give the checks more history. A member who logs in less often than the retention period looks like they're on a new device and IP each time.

### With queuedjobs

`dev/build` queues `PruneSuspiciousLoginAttemptsJob`. It deletes old attempts, then queues itself to run again a day later. Nothing else to set up, as long as your queue runner is running.

### Without queuedjobs

Run the task from cron, for example daily:

```bash
vendor/bin/sake tasks:suspicious-login-prune
vendor/bin/sake tasks:suspicious-login-prune --days=30   # override prune_after_days
```

## Deleting a member

Deleting a member deletes all their login attempts.
