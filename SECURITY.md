# Security policy

Frappe Defender watches a site for attacks, so a hole in Frappe Defender matters more than most. Thank you for reporting one.

## Report a vulnerability

Report it privately, not in a public issue:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability**.

Include the Frappe Defender and Frappe versions, the steps to reproduce it, and what an attacker could do with it.

You will get a reply within 3 working days. A confirmed issue is fixed in a new release, and you are credited in the release notes unless you ask not to be.

## Supported versions

Only the latest release gets security fixes.

## What Frappe Defender does to protect itself

- Every Frappe Defender API method is for System Managers only, and none of them can be called by a signed-out visitor.
- Alerts never contain a secret value. Stored secrets are kept as salted fingerprints, never as the secret itself.
- Security Alerts can't be deleted from Desk. If one is deleted anyway, for example from the console, that raises a new Critical alert.
- Switching an alert off, or removing an alert email, Raven channel or Telegram chat, raises a Critical alert. That alert also goes to the channels as they were before the change.
- Uninstalling Frappe Defender sends an alert to every channel first.
- Frappe Defender never stops a save or a login. If one of its checks fails, the error is logged and the save goes ahead.
- The app code scan only reads files. It never imports or runs an app's code, and it masks any secret it finds.

## Out of scope

- Findings that need System Manager access first. A System Manager can already change everything on the site.
- Holes in Frappe, ERPNext or other apps. Report those to the people who make them. For Frappe, see <https://frappe.io/security>.
