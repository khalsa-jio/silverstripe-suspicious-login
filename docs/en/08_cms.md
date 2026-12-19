# CMS

## Login attempts

**Login attempts** in the CMS menu (`/admin/login-attempts`) lists every recorded attempt, newest first: time, member, result (successful, failed, blocked or reported), IP address, location, score and risk level.

![Login attempts admin listing time, member, result, IP address, location, score and risk](_images/login-attempts.png)

- Filter by IP address, country, risk level and result. Use the search icon at the top right.
- Export to CSV or print.
- Attempts are read-only. Only administrators can delete them.

Click an attempt to see why it scored what it did, where it came from and the device:

![Detail of a blocked login: result, member, risk, the reasons with their scores, location, IP address and device](_images/login-attempt-detail.png)

## Member login security

Edit a member under **Security** and open **Login security**:

- **Allowed login countries**: see [Allowed countries](06_allowed_countries.md).
- **Login history**: the member's attempts, newest first.

![Login security tab on a member](_images/member-login-security.png)

Changing a member's details may first ask you to verify your password ("sudo mode"). That's Silverstripe core protecting the Security section.

## Permissions

The module adds two permissions under **Roles and access permissions**. Administrators have both already.

| Permission | Code | Allows |
|---|---|---|
| View login attempts and their risk scores | `VIEW_SUSPICIOUS_LOGIN_ATTEMPTS` | The **Login attempts** section, and the login history and a read-only view of allowed countries on members |
| Change other members' allowed login countries | `MANAGE_ALLOWED_LOGIN_COUNTRIES` | Editing allowed countries for members other than yourself |

Editing members also needs Silverstripe's own access to the Security section.

To give a security or support team access without making them administrators:

1. Open **Security** and go to the **Groups** tab.
2. Create a group, or edit one, for example "Security team".
3. On the **Permissions** tab, tick the permissions they need, and **Access to 'Security' section** if they should edit members.
4. Add the people to the group on its **Members** tab.

![Group permissions with the two login security permissions](_images/group-permission.png)
