<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1.5; color: #1f2933; max-width: 560px; margin: 0 auto; padding: 24px;">
    <h1 style="font-size: 22px; margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.HEADING 'Suspicious login detected' %></h1>

    <p style="margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.INTRO 'We noticed a login to your {site} account that looks unusual.' site=$SiteName %></p>

    <table role="presentation" cellpadding="0" cellspacing="0" style="width: 100%; border-collapse: collapse; margin: 0 0 20px; background: #f5f7fa; border-radius: 6px;">
        <tr><td style="padding: 8px 12px; width: 110px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.TIME 'Time:' %></td><td style="padding: 8px 12px;">$Attempt.Created.Nice</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.LOCATION 'Location:' %></td><td style="padding: 8px 12px;">$Place</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.IP 'IP address:' %></td><td style="padding: 8px 12px;">$Attempt.IPAddress</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.DEVICE 'Device:' %></td><td style="padding: 8px 12px; overflow-wrap: anywhere; word-break: break-word;">$Device</td></tr>
    </table>

    <% if $Reasons.Count %>
        <h2 style="font-size: 16px; margin: 0 0 8px;"><%t KhalsaJio\\SuspiciousLogin\\Email.WHY 'Why this login looks unusual' %></h2>
        <ul style="margin: 0 0 20px; padding-left: 20px;">
            <% loop $Reasons %><li style="margin: 0 0 4px;">$reason</li><% end_loop %>
        </ul>
    <% end_if %>

    <p style="margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.IF_YOU 'If this was you, you can ignore this email.' %></p>

    <% if $ReportLink %>
        <p style="margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.NOT_YOU 'If it wasn\'t you, report it now. We will lock your account and email you a link to set a new password.' %></p>
        <p style="margin: 0 0 16px;">
            <a href="$ReportLink" style="display: inline-block; background: #b42318; color: #ffffff; text-decoration: none; font-weight: 600; padding: 10px 18px; border-radius: 6px;"><%t KhalsaJio\\SuspiciousLogin\\Email.REPORT 'This wasn\'t me' %></a>
        </p>
    <% else %>
        <p style="margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.CHANGE_PASSWORD 'If it wasn\'t you, change your password right away.' %></p>
    <% end_if %>
</div>
