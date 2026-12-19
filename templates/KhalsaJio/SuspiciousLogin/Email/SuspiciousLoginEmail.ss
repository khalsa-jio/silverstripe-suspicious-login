<h1><%t KhalsaJio\\SuspiciousLogin\\Email.HEADING 'Suspicious login detected' %></h1>

<p><%t KhalsaJio\\SuspiciousLogin\\Email.INTRO 'We noticed a login to your {site} account that looks unusual.' site=$SiteName %></p>

<p style="line-height: 1.6; overflow-wrap: break-word; word-break: break-word;">
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.TIME 'Time:' %></strong> $Attempt.Created.Nice<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.IP 'IP address:' %></strong> $Attempt.IPAddress<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.LOCATION 'Location:' %></strong> $Place<br>
    <strong><%t KhalsaJio\\SuspiciousLogin\\Email.DEVICE 'Device:' %></strong> $Device
</p>

<% if $Reasons.Count %>
    <h2><%t KhalsaJio\\SuspiciousLogin\\Email.WHY 'Why this login looks unusual' %></h2>
    <ul>
        <% loop $Reasons %><li>$reason</li><% end_loop %>
    </ul>
<% end_if %>

<p><%t KhalsaJio\\SuspiciousLogin\\Email.IF_YOU 'If this was you, you can ignore this email.' %></p>

<% if $ReportLink %>
    <p>
        <%t KhalsaJio\\SuspiciousLogin\\Email.NOT_YOU 'If it wasn\'t you, report it now. We will lock your account and email you a link to set a new password.' %><br>
        <a href="$ReportLink"><%t KhalsaJio\\SuspiciousLogin\\Email.REPORT 'This wasn\'t me' %></a>
    </p>
<% else %>
    <p><%t KhalsaJio\\SuspiciousLogin\\Email.CHANGE_PASSWORD 'If it wasn\'t you, change your password right away.' %></p>
<% end_if %>
