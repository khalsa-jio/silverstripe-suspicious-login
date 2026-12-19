# Troubleshooting

## Behind a proxy or load balancer

The module uses `HTTPRequest::getIP()`. Behind a proxy, load balancer or CDN, that's the proxy's address unless Silverstripe trusts the proxy. Every login then looks like it comes from the same place, and IP and location checks are meaningless.

Set the proxy addresses in `.env`:

```bash
SS_TRUSTED_PROXY_IPS="10.0.0.0/8"
```

If your proxy sends the client IP in a header other than `X-Forwarded-For`, configure `TrustedProxyMiddleware`'s `ProxyIPHeaders` too. Check the IPs in **Login attempts** after a few logins.

## Failed logins are not recorded

Silverstripe only calls its failed login hooks when `Member.lock_out_after_incorrect_logins` (default 10) or `Security.login_recording` is on. If both are off, nothing is recorded and `FailedAttemptsCheck` and `CredentialStuffingCheck` never flag anything. Turn one back on:

```yaml
SilverStripe\Security\Security:
  login_recording: true
```

## silverstripe/mfa and account lockout

silverstripe/mfa checks the password twice when a login fails, so Silverstripe's own lockout counts each wrong password twice. With the default `lock_out_after_incorrect_logins: 10`, accounts lock after 5 wrong passwords. This is core behaviour, not caused by this module. The module records each failed login once.

## A member gets "new device" emails every time

- They clear cookies, use private windows, or a browser that blocks cookies. Each looks like a new device to `CookieFingerprinter`.
- They log in less often than `prune_after_days`, so their history has been deleted.
- Their logins are reported as "this wasn't me" or blocked, so they never become trusted history.

## Every login is "unusual" after deploying

New members, and all members on a new install, have no history. Start with `MonitorOnlyPreset` for a week or two. See [Getting started](01_getting_started.md#rolling-out-on-an-existing-site).

## Emails are not sent

- With queuedjobs installed, emails are sent by the queue. Check the queue runner is running and look in **Jobs** for `SendSuspiciousLoginEmailJob`.
- Mail errors are logged, not shown to the member.

## The attacker is still logged in after "this wasn't me"

Ending existing sessions needs silverstripe/session-manager. Without it, locking the account and resetting the password stops new logins, but a session that's already open stays open until it expires.

## Testing locally from other countries

To see how logins from different networks are scored without a VPN, let your local site take the client IP from a custom header. **Development only**: in production this would let anyone choose their IP.

```yaml
---
Name: app-suspicious-login-local
Only:
  environment: dev
---
SilverStripe\Core\Injector\Injector:
  SilverStripe\Control\Middleware\TrustedProxyMiddleware:
    properties:
      ProxyIPHeaders:
        - X-Test-Client-IP
```

```bash
# .env, local only
SS_TRUSTED_PROXY_IPS="*"
```

Then send the header from a browser extension or test script, for example `X-Test-Client-IP: 8.8.8.8` for a US address. Some local proxies, such as DDEV's, overwrite `X-Forwarded-For`, which is why a custom header is used.
