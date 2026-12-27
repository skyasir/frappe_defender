<p align="center">
  <img src="assets/icon.svg" alt="Frappe Watchtower" height="96">
</p>

<h1 align="center">Frappe Watchtower</h1>

<p align="center">
  Security score, intrusion alerts and secret-rotation tracking for Frappe and ERPNext sites.<br>
  <em>Built after the <a href="https://docs.frappe.io/cloud/security-incident-2026-12-23">December 2026 Frappe Cloud incident</a>. Spot an attack in minutes, not hours.</em>
</p>

Watchtower runs inside your site, so it works on Frappe Cloud as well as self-hosted benches. It checks how well your site is locked down, alerts you within seconds when something risky changes, and keeps track of which stored secrets are overdue for rotation.

It was built after the Frappe Cloud security incident of 23 December 2026. On the breached sites, attackers added users, granted admin roles, generated API keys and added Server Scripts, and they guessed weak passwords. Watchtower watches for each of those.

## Features

**Security score.** A scan checks the following and gives a weighted score with a fix-it link for each problem:

- password policy and lockout
- 2FA, on the site and on each admin role
- session length and public signup
- how many System Managers there are, and whether Administrator is used day to day
- desk users who have been inactive for 90 days
- API keys on admin accounts
- Server Scripts
- overdue secrets
- whether alerts have more than one channel

It runs daily, and whenever you press **Run Security Scan**.

**Instant alerts.** You get an email, Slack or Telegram message when:

- a new user is created
- a privileged role (System Manager by default, or any role you list) is granted
- an API key or secret is generated
- a Server Script is created or changed
- one IP fails to log in too many times in a short window
- an admin logs in from an IP they never used before

Every alert is also saved as a **Security Alert** record that your team can mark as checked.

**Stored secrets.** Watchtower lists every secret saved on the site, from `site_config.json` keys and every encrypted Password field, and shows when each one last changed. Rotation is detected on its own, by comparing salted fingerprints. **The secret values themselves are never stored, shown or sent.** You can set a breach date so every secret not rotated since then is flagged.

**Dashboard at `/watchtower`.** A frappe-ui app in Frappe's Espresso design: the score, KPI cards, a score-over-time chart, a "What to fix" list, and pages for alerts, secrets and settings. A yellow **caution banner** appears while the site is At Risk, has unchecked Critical alerts, or has overdue secrets.

**Report to Frappe.** On Frappe Cloud sites, every alert has a **Report to Frappe** button. It drafts an incident report with the site, the event, the time, the IP and recent login activity, and never includes secrets. One click copies the report and opens a new ticket on the Frappe support portal with the subject filled in. You can email security@frappe.io instead. Nothing is sent until you submit the ticket yourself.

## Building the frontend

```bash
cd apps/watchtower
yarn install   # also installs frontend/
yarn build     # writes watchtower/public/frontend and watchtower/www/watchtower.html
```

`bench build` runs this for you.

## Built for Frappe v16

- **v16 navigation:** a module **Sidebar** and a **Dock** entry, an **Apps screen** tile that only System Managers see, and **Awesome Bar** results (type "security", "secret" or "alert").
- **Background delivery:** alerts are sent from a background job after the commit, so document hooks never commit or wait on a webhook.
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
bench get-app https://github.com/skyasir/watchtower
bench --site your-site install-app watchtower
```

Then open **Watchtower Settings** and add your alert channels.

On Frappe Cloud, add the app to your bench from its GitHub URL, deploy, and install it on the site.

## Running the tests

```bash
bench --site your-test-site set-config allow_tests true
bench --site your-test-site run-tests --app watchtower
```

## Screenshots

Taken on a local test site. The alerts are made-up examples.

**Dashboard:** caution banner, security score, score history, what to fix and recent alerts.

![Watchtower dashboard](docs/screenshots/dashboard.png)

**Alerts:** every security event, with Report to Frappe and Checked on each one.

![Alerts](docs/screenshots/alerts.png)

**Report to Frappe:** a ready-made incident report for the Frappe support portal. It contains no secrets.

![Report to Frappe](docs/screenshots/report-to-frappe.png)

**Secrets:** each stored secret and its rotation status. Values are never stored or shown.

![Secrets](docs/screenshots/secrets.png)

**Settings:** where alerts go and what to watch.

![Settings](docs/screenshots/settings.png)

## Disclaimer

Watchtower is an independent app. It is not made or endorsed by Frappe Technologies. It reduces risk but cannot prevent every attack. Keep your apps up to date and follow Frappe's security advisories.

## License

MIT. See [license.txt](license.txt).

<!-- portfolio:start -->
---

<p align="center">
  <a href="https://yasirshaikh.in/?app=watchtower">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://yasirshaikh.in/files/yasir-logo-on-dark.svg">
      <img src="https://yasirshaikh.in/files/yasir-logo.svg" alt="Yasir Shaikh" height="64">
    </picture>
  </a>
</p>

<p align="center">
  Built by <a href="https://yasirshaikh.in/">Yasir Shaikh</a>, ERPNext consultant and Frappe developer.<br>
  <a href="https://yasirshaikh.in/?app=watchtower">See this app on my portfolio</a>
</p>
<!-- portfolio:end -->
