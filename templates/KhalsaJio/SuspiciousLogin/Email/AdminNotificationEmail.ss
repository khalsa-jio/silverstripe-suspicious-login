<h1><%t KhalsaJio\\SuspiciousLogin\\Email.ADMIN_HEADING 'Suspicious login on {site}' site=$SiteName %></h1>

<p style="line-height: 1.6; overflow-wrap: break-word; word-break: break-word;">
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.MEMBER 'Member:' %></strong> <% if $Member.Exists %>$Member.Name ($Member.Email)<% else %>$Attempt.Identifier<% end_if %><br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.TIME 'Time:' %></strong> $Attempt.Created.Nice<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.RISK 'Risk:' %></strong> $Attempt.RiskLevel ($Attempt.RiskScore)<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.IP 'IP address:' %></strong> $Attempt.IPAddress<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.LOCATION 'Location:' %></strong> $Place<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.DEVICE 'Device:' %></strong> $Device
</p>

<% if $Reasons.Count %>
    <ul>
        <% loop $Reasons %><li>+$score $reason</li><% end_loop %>
    </ul>
<% end_if %>
