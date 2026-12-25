# Drivers

Drivers are swapped with the Injector in YAML.

## Geolocation

Turns an IP address into a country, city and coordinates.

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Geolocation\GeolocationDriver:
    class: KhalsaJio\SuspiciousLogin\Geolocation\MaxmindDriver
```

| Driver | Notes |
|---|---|
| `IpinfoDriver` (default) | Sends public IPs to ipinfo.io. Works without a token within their free limits. Set `IPINFO_TOKEN` for your own account |
| `MaxmindDriver` | Local GeoLite2 or GeoIP2 City database. No data leaves the server. Needs `composer require geoip2/geoip2` and `MAXMIND_DATABASE_PATH` |
| `CloudflareDriver` | Reads `CF-IPCountry` and Cloudflare's visitor location headers. Only use it when all traffic goes through Cloudflare, otherwise clients can send these headers themselves |
| `NullDriver` | No lookups. Location checks pass |

- Private and reserved IPs are never looked up.
- Results are cached for `geolocation_cache_ttl` seconds (one week).
- If a lookup fails or takes longer than 2 seconds, the login goes ahead with no location.

To use another service, implement `GeolocationDriver::locate(string $ip): ?Location`.

## IP reputation

Only used by `IpReputationCheck`, which isn't in the default preset.

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\IpReputation\IpReputationDriver:
    class: KhalsaJio\SuspiciousLogin\IpReputation\AbuseIpDbDriver
```

| Driver | Notes |
|---|---|
| `NullDriver` (default) | Nothing is flagged |
| `TorDriver` | Downloads the Tor Project exit node list, cached for an hour (`TorDriver.list_cache_ttl`) |
| `AbuseIpDbDriver` | Looks up the abuse confidence score. Needs `ABUSEIPDB_KEY` |
| `VpnDetectionDriver` | Looks up VPNs and Tor with [VPNDetection](https://vpndetection.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-silverstripe-suspicious-login). Set `VPNDETECTION_API_KEY` (free) for the VPN flag |

`VpnDetectionDriver` leaves `isVpn` as `null` when the answer has no VPN flag, and `IpReputationCheck` doesn't flag that. iCloud Private Relay isn't counted as a VPN.

Results are cached for `ip_reputation_cache_ttl` seconds (one day). Failed lookups aren't cached. In your own driver, return `new IpReputation(lookupFailed: true)` when the service can't be reached.

## Device fingerprints

Tells apart the devices a member logs in from.

| Fingerprinter | Notes |
|---|---|
| `CookieFingerprinter` (default) | Sets a random ID in an HTTP-only, SameSite=Lax cookie for a year and stores a SHA-256 hash of it. Tells apart browsers with the same user agent. Clearing cookies or a private window looks like a new device |
| `UserAgentFingerprinter` | Hashes the user agent without version numbers. Use it for stateless logins such as APIs. Every browser of the same make on the same OS looks like the same device |

```yaml
SilverStripe\Core\Injector\Injector:
  KhalsaJio\SuspiciousLogin\Fingerprinters\DeviceFingerprinter:
    class: KhalsaJio\SuspiciousLogin\Fingerprinters\UserAgentFingerprinter

KhalsaJio\SuspiciousLogin\Fingerprinters\CookieFingerprinter:
  cookie_name: suspicious_login_device
  cookie_lifetime_days: 365
```
