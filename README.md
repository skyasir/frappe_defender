<p align="center">
  <img src="assets/icon.svg" alt="Frappe Defender" height="96">
</p>

<h1 align="center">Frappe Defender</h1>

<p align="center">
  Live attack detection, a security score and secret-rotation tracking for Frappe and ERPNext sites.<br>
  <em>Spot an attack in minutes, not hours, and know exactly what to do next.</em>
</p>

Frappe Defender runs inside your site, so it works on Frappe Cloud as well as self-hosted benches. It watches for the moves attackers make once they reach a Frappe site, tells every admin the moment one happens, and keeps a running check on how well the site is locked down.

It started after the [Frappe Cloud incident of 23 December 2026](https://docs.frappe.io/cloud/security-incident-2026-12-23), where attackers added users, granted admin roles, generated API keys and added Server Scripts. It is built to grow with new attacks, not just to replay that one.

## Features

**Live pop-ups.** The moment an alert is raised, every System Manager who is signed in sees it: a pop-up in the desk for High and Critical alerts, a toast for the rest, and an entry in the notification bell. Alerts raised while nobody was signed in are shown on the next page load.

**Possible attack in progress.** Any one risky change can be routine. Two or more different ones close together are how a takeover looks, so Frappe Defender raises one Critical alert that lists what happened, minute by minute, and the steps to take now. The window is 60 minutes by default.

**Messages.** Every alert also goes out by email, to a [Raven](https://github.com/The-Commit-Company/raven) channel, or to Telegram. Raven posts come from a bot of your choice and link back to the alert.

**Security score.** A daily scan runs 18 checks and gives a weighted score with a fix-it link for each problem. It covers 2FA, password policy and lockout, session length, signup, admin count, unused accounts, API keys, Server Scripts, Client Scripts, Webhooks, Guest permissions, secret rotation, alert channels and custom app code.

**Stored secrets.** Frappe Defender lists every secret saved on the site, from `site_config.json` keys and every encrypted Password field, and shows when each one last changed. Rotation is detected on its own, by comparing salted fingerprints. **The secret values themselves are never stored, shown or sent.**

**Dashboard at `/defender`.** A frappe-ui app in Frappe's Espresso design, in light or dark theme. It has:

- a live threat status
- the score, with login and alert trends
- the attack surface: admins, API keys, scripts, webhooks, other ways to sign in, Guest access, unused accounts
- password-guessing IPs and recent logins
- security checks, worst first

Press <kbd>Ctrl</kbd>/<kbd>⌘</kbd> + <kbd>K</kbd> to jump to any page. Theme, Settings, Back to Desk and Log out are in the profile menu.

**Alert page.** Each alert walks you through three steps: what happened, every change made, then respond. **Undo their changes** lists the attacker's changes, each with one button: disable the user, remove the role, revoke the API key, disable the webhook or script. **Undo all** does them together. Nothing is deleted, so a mistake can be put back from Desk. Below that is the rest of the checklist. Steps the scan can measure (admins who changed their password, keys rotated) show their progress and tick themselves. Ticks, an incident status (Open, Investigating, Resolved) and an **incident log** of who did what are kept with the alert, so the whole team sees the same page.

**Access.** Everyone who can sign in to Desk, with their roles, 2FA, API key and last login. People who were made, given an admin role or an API key in the last week are flagged first, with a **Disable** button that also signs them out. **Require 2FA for admins** turns on two-factor login for every admin role.

**Live scan.** **Run scan** opens a view of the scan as it runs on the server: each check appears with its result the moment it finishes, then the new score and how it moved since the last scan.

**App code.** Frappe Defender reads the Python in your custom apps and checks it against Frappe's own coding guidelines (the ERPNext Code Security Guidelines and the database API docs). It points at the patterns behind most Frappe app holes: SQL built from strings, methods anyone can call without signing in, methods that skip permissions without checking who is calling, `eval` or shell commands, raw SQL that skips permissions, any `frappe.db.sql` where the ORM would do, API arguments without type hints, whole documents taken from the request, fetching a URL the caller chooses, and keys written into the code. Each finding shows the file and line, why it is risky and how to fix it, and can be ignored once you have checked it. The scan runs after every deploy (`bench migrate`) and with the daily scan, and raises an alert when new code adds a finding. It only reads files; it never imports or runs an app's code, and it masks any key it finds. Apps made by Frappe are skipped unless you switch them on in Settings.

**Live protection for custom apps.** Each finding shows who can reach it (anyone on the internet, any signed-in user, or readers of the document), the endpoint, what an attacker could do, the code around the line and a suggested fix as a diff. Fixes follow Frappe's own guidance: reads move from raw `frappe.db.sql` to `frappe.get_list` (which applies the caller's permissions) or `frappe.get_all`, with `frappe.qb` advised for joins and totals; whitelisted arguments get type hints; and `ignore_permissions` gives way to `frappe.has_permission(..., throw=True)`. Raw SQL in an API method that never checks the caller is flagged too, because `frappe.db.sql` skips permissions. Calls to custom app methods whose arguments look like SQL injection, Python code, template tricks or path traversal are logged and raise an Injection Attempt alert, Critical when the method has an open finding. Frappe Defender never stops a call on a guess. **Block this method** refuses every call to it with 403 until you unblock it, logs each stopped call and raises a Blocked Call alert. Calls appear on the finding page as they arrive.

**Frappe Defender guards itself.** An attacker's first move is to switch the alarm off, so switching off an alert, or removing an alert email, Raven channel or Telegram chat, raises a Critical alert that also goes to the channels as they were before. Security Alerts can't be deleted from Desk, and deleting one anyway raises an alert. Uninstalling Frappe Defender sends an alert first. A bug in Frappe Defender never blocks a save or a login: the error is logged and the save goes ahead. See [SECURITY.md](SECURITY.md) to report a vulnerability.

**Report to Frappe.** On Frappe Cloud sites, every alert has a **Report to Frappe** button. It drafts an incident report with the site, the event, the time, the IP and recent login activity, and never includes secrets. One click copies the report and opens a new ticket on the Frappe support portal with the subject filled in. Nothing is sent until you submit the ticket yourself.

## Threat coverage

| Attack | What Frappe Defender watches | Alert |
|---|---|---|
| Account takeover | New users, privileged roles granted, API keys generated | New User, Privileged Role, API Key |
| Password guessing | Many failed logins from one IP | Failed Logins |
| Password spraying | Failed logins on many accounts at once, from any IPs | Password Spraying |
| Stolen credentials | An admin logging in from an IP they never used | New IP Login |
| Session abuse | A user being impersonated | Impersonation |
| Lowering the defences | 2FA turned off, password policy relaxed, more login attempts, longer sessions, guest uploads, public signup | Settings Weakened |
| Persistence on the server | Server Scripts created or changed | Server Script |
| Code in users' browsers | Client Scripts, website JavaScript, Custom HTML Block scripts | Client Script |
| Data leaving the site | Webhooks to outside hosts, bursts of exports | Integration Change, Data Export |
| New ways to sign in | OAuth clients, social login keys, LDAP | Integration Change |
| Open permissions | Guest or All given access to a DocType | Permission Change |
| Sabotage | Bulk deletions by one user | Mass Deletion |
| Malicious files | Public HTML, SVG, JavaScript and script files | Risky File |
| Scripts and AI agents | One user changing documents faster than a person can | Automation Burst |
| Holes in custom apps | New risky code after a deploy: SQL built from strings, open guest methods, missing permission checks, `eval` and shell commands, SSRF, keys in the code | App Code |
| Attacks on custom apps | SQL injection, Python code, template and path tricks sent to a custom app method; calls to a method you blocked | Injection Attempt, Blocked Call |
| Covering their tracks | Frappe Defender alerts switched off, alert channels removed, alerts deleted, Frappe Defender uninstalled | Settings Weakened |
| Several of the above together | Two or more different kinds within the window | Possible Attack |

Each detector can be turned off in **Settings**.

### On the roadmap

- **Canary credentials:** a decoy user and API key that nobody should ever use, so any use is an alert.
- **API abuse:** unusual request rates per API key, and keys used from new IPs.
- **Known vulnerabilities:** compare installed Frappe and app versions with published security advisories.
- **App integrity:** spot files changed inside installed apps, and apps installed or updated without a deploy.
- **Login location:** new countries and impossible travel, with an optional GeoIP database.
- **More channels:** WhatsApp, Microsoft Teams and generic webhooks.

### Adding a detector

Detectors live in `frappe_defender/detectors/`, one module per attack family. A detector is a small function that takes `(doc, method=None)`, returns early when `skip("<toggle>")` says so, and calls `raise_alert(...)`. Register it in `doc_events` in `hooks.py`. If it should count towards **Possible attack in progress**, add its alert type to `attack.ATTACK_TYPES`. The `burst()` helper counts events per user or IP in a time window.

## Building the frontend

```bash
cd apps/frappe_defender
yarn install   # also installs frontend/
yarn build     # writes frappe_defender/public/frontend and frappe_defender/www/defender.html
```

`bench build` runs this for you.

## Built for Frappe v16

- **v16 navigation:** a module **Sidebar** and a **Dock** entry, an **Apps screen** tile that only System Managers see, and **Awesome Bar** results (type "security", "secret" or "alert").
- **Realtime:** pop-ups go out over Frappe's socket when the request commits, and the live scan streams each check over the same socket; messages are sent from a background job, so document hooks never wait on a webhook.
- **v16 conventions:**
  - typed controllers (`export_python_type_annotations`)
  - `IntegrationTestCase` and `UnitTestCase` tests
  - an explicit `creation` sort order
  - POST-only whitelisted actions
  - Security Alerts cleaned up by the standard log cleanup (`default_log_clearing_doctypes`)
- **Ready for v17 user IDs:** users are named through `get_user_display_id` and emailed through `get_email_addresses`, so nothing assumes the user ID is an email.

## Requirements

- Frappe Framework v16
- Python 3.14+ and Node 24+, as Frappe v16 requires

## Installation

```bash
cd ~/frappe-bench
bench get-app https://github.com/skyasir/frappe_defender
bench --site your-site install-app frappe_defender
```

Then open **Defender Settings** and add your alert channels. The first security scan runs in the background as soon as the app is installed, then once a day. To run one again, click **Run scan** on the dashboard at `/defender`.

On Frappe Cloud, add the app to your bench from its GitHub URL, deploy, and install it on the site.

### Moving from Watchtower

Frappe Defender used to be called Watchtower (release [v0.1.0](https://github.com/skyasir/frappe_defender/releases/tag/v0.1.0) is the last one under that name). Installing Frappe Defender on a site that has Watchtower takes over its alerts, scans, secrets, findings, blocked methods and settings, including the Telegram token and the fingerprint salt.

```bash
cd ~/frappe-bench
# Take the old app off the bench. Don't use `bench remove-app`: it uninstalls from every site first.
sed -i.bak '/^watchtower$/d' sites/apps.txt && rm -rf apps/watchtower && ./env/bin/pip uninstall -y watchtower
bench get-app https://github.com/skyasir/frappe_defender
bench --site your-site install-app frappe_defender
bench --site your-site migrate
bench restart
```

The dashboard moves from `/watchtower` to `/defender`.

### Updating

```bash
bench update --apps frappe_defender
```

## Running the tests

Use a separate test site. On sites with ERPNext, `run-tests` first runs ERPNext's test setup, which creates a test company and other records.

```bash
bench --site your-test-site set-config allow_tests true
bench --site your-test-site run-tests --app frappe_defender
```

## Screenshots

Taken on a local test site. The alerts are made-up examples.

**Dashboard:** the live attack banner, security score, the checks to fix first, recent alerts and the attack surface.

![Frappe Defender dashboard](docs/screenshots/dashboard-light.png)

**Desk pop-up:** every signed-in System Manager sees it the moment several risky changes happen together.

![Possible attack pop-up in the desk](docs/screenshots/desk-popup.png)

**Alert page:** what happened, every change made, then undo them with one click and work through the rest.

![Alert page](docs/screenshots/attack-page.png)

**App code:** a SQL injection in a custom app, blocked after an attack: who can reach it, the calls Frappe Defender saw, the code and the fix.

![App code](docs/screenshots/code.png)

## Disclaimer

Frappe Defender is an independent app. It is not made or endorsed by Frappe Technologies. It reduces risk but cannot prevent every attack. Keep your apps up to date and follow Frappe's security advisories.

## License

MIT. See [license.txt](license.txt).

<!-- portfolio:start -->
---

<p align="center">
  <a href="https://yasirshaikh.in/?app=frappe_defender">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://yasirshaikh.in/files/yasir-logo-on-dark.svg">
      <img src="https://yasirshaikh.in/files/yasir-logo.svg" alt="Yasir Shaikh" height="64">
    </picture>
  </a>
</p>

<p align="center">
  Built by <a href="https://yasirshaikh.in/">Yasir Shaikh</a>, ERPNext consultant and Frappe developer.<br>
  <a href="https://yasirshaikh.in/?app=frappe_defender">See this app on my portfolio</a>
</p>
<!-- portfolio:end -->
