<div style="font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1.5; color: #1f2933; max-width: 560px; margin: 0 auto; padding: 24px;">
    <h1 style="font-size: 22px; margin: 0 0 16px;"><%t KhalsaJio\\SuspiciousLogin\\Email.ADMIN_HEADING 'Suspicious login on {site}' site=$SiteName %></h1>

    <table role="presentation" cellpadding="0" cellspacing="0" style="width: 100%; border-collapse: collapse; margin: 0 0 20px; background: #f5f7fa; border-radius: 6px;">
        <tr><td style="padding: 8px 12px; width: 110px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.MEMBER 'Member:' %></td><td style="padding: 8px 12px;"><% if $Member.Exists %>$Member.Name ($Member.Email)<% else %><%t KhalsaJio\\SuspiciousLogin\\Email.UNKNOWN_ACCOUNT 'Unknown account' %><% end_if %></td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.RISK 'Risk:' %></td><td style="padding: 8px 12px;">$Attempt.RiskLabel</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.TIME 'Time:' %></td><td style="padding: 8px 12px;">$Attempt.Created.Nice</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.LOCATION 'Location:' %></td><td style="padding: 8px 12px;">$Place</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.IP 'IP address:' %></td><td style="padding: 8px 12px;">$Attempt.IPAddress</td></tr>
        <tr><td style="padding: 8px 12px; color: #52606d; vertical-align: top;"><%t KhalsaJio\\SuspiciousLogin\\Email.DEVICE 'Device:' %></td><td style="padding: 8px 12px; overflow-wrap: anywhere; word-break: break-word;">$Device</td></tr>
    </table>

    <% if $Reasons.Count %>
        <h2 style="font-size: 16px; margin: 0 0 8px;"><%t KhalsaJio\\SuspiciousLogin\\Email.ADMIN_WHY 'Reasons' %></h2>
        <ul style="margin: 0 0 20px; padding-left: 20px;">
            <% loop $Reasons %><li style="margin: 0 0 4px;">+$score $reason</li><% end_loop %>
        </ul>
    <% end_if %>
</div>
