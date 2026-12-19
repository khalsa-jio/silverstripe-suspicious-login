<!DOCTYPE html>
<html lang="$ContentLocale">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex">
    <title>$Title</title>
</head>
<body>
    <h1>$Title</h1>
    <% if $State == 'confirm' %>
        <p><%t KhalsaJio\\SuspiciousLogin\\Control\\ReportLoginController.CONFIRM 'Report the login on {time} from {place} as not yours?' time=$Attempt.Created.Nice place=$Attempt.PlaceLabel %></p>
        <p><%t KhalsaJio\\SuspiciousLogin\\Control\\ReportLoginController.CONSEQUENCES 'We will lock your account, sign it out of remembered devices and email you a link to set a new password.' %></p>
        <form id="ReportLoginForm" method="post" action="$FormAction">
            <input type="hidden" id="ReportLoginForm_SecurityID" name="$SecurityTokenName" value="$SecurityID">
            <button type="submit"><%t KhalsaJio\\SuspiciousLogin\\Control\\ReportLoginController.SUBMIT 'This wasn\'t me' %></button>
        </form>
    <% else_if $State == 'done' %>
        <p><%t KhalsaJio\\SuspiciousLogin\\Control\\ReportLoginController.DONE 'Thanks. Your account is locked and we have emailed you a link to set a new password.' %></p>
    <% else %>
        <p><%t KhalsaJio\\SuspiciousLogin\\Control\\ReportLoginController.INVALID 'This link is invalid, already used or expired. Reset your password from the login page to secure your account.' %></p>
    <% end_if %>
</body>
</html>
