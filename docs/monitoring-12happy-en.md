# Monitoring an Open-Source Project with 12happy — A Practical Guide

> A field guide by Sangseon Lee ([lsszz2100](https://github.com/lsszz2100)), maintainer of VibeHacking (MIT), written after setting this up on the project myself.
> **Disclosure:** VibeHacking received the 12happy Pro plan free for 12 months through the 12happy Open Source Program. That fact, along with the drawbacks, is written out in full below.
> Last updated: 2026-12-27 (prices and policies can change — check the [pricing page](https://www.12hpy.com/pricing) before paying).
> 한국어 가이드: [12happy로 오픈소스 프로젝트 모니터링하기](monitoring-12happy-ko.md)

---

## 1. What is 12happy?

12happy is an external uptime monitoring service for websites and APIs. It checks your site periodically from the outside and alerts you when something goes down. There is nothing to install — it sends requests the same way a visitor's browser would.

- **Three check locations**: New York, Amsterdam, and Tel Aviv.
- **How it behaves by default**: it checks from the nearest location, and if that fails it **re-checks from another location once** before sending an alert. The idea is to tell a brief network blip apart from a real outage.
- **Where data is stored**: your account and monitoring data live in Amsterdam (EU). Times shown across the site are UTC.
- **One-off check without an account**: enter a URL on the [12hpy.com home page](https://www.12hpy.com/) and it checks from all three locations right away. From a terminal, `npx 12happy check https://example.com` does the same.
- **API, MCP, and CLI**: a REST API, an MCP server (`12happy-mcp`), and a CLI (`npx 12happy`). The MCP server and CLI are MIT-licensed open source, and even the Free plan includes one API key.

## 2. The Open Source Program: Pro free for 12 months

Public repositories can apply to get the Pro plan at no cost. According to the official page ([12hpy.com/open-source](https://www.12hpy.com/open-source), updated 2026-12-25), here is what that means.

**What you get**

- Pro plan free for 12 months (renewed every year as long as the project stays active)
- **20 monitors**, minimum **60-second** interval
- Your choice of the three check locations
- **3 status pages** (each can use its own custom domain)
- **365-day** history
- **Webhook and PagerDuty** alerts included (SMS alerts and visual monitors excluded)

**Who is eligible**

- A public repository with an OSI-approved or FSF free license
- A commit within the last 90 days
- What you monitor is the project's own service (site, docs, package registry, demo, API)
- You do not sell a paid plan or paid hosting plan of your own
- Up to 3 projects per person

**No strings attached**

The official page states that nothing is required in return. Putting a badge or a status page link in your README is welcome, but it is explicitly not a condition.

**How to apply**

1. Create a free 12happy account first — use the same email address you will apply with.
2. Send an email to `support@12hpy.com` with these four things:
   - a link to the repository
   - your 12happy account email
   - what you want monitored (site, docs, registry, or API URL)
   - a one-line description of the project
3. You get a reply within 2 business days.

**How it went for VibeHacking**

- It started with one application email. During review I cleaned up wording about a paid edition in the repository in two passes, and it was approved three days later (2026-12-24 local time).
- The workspace state shown in the console after approval (as of 2026-12-27): plan Pro, monitors 1/20, team 1/3, status pages 1/3, status page email subscribers 0/1000, minimum check interval 1 minute, history 12 months, choose from 3 check locations, escalation 1 step, API 120 requests/minute.

**Renewal and leaving**

- It renews every year if there are commits in the last 90 days and the account is actually being used.
- If you neither log in nor run a check for 90 days, or you monitor hosts that are not part of the project, the account drops to Free. Your data is not deleted.
- To leave the program, send one email to `support@12hpy.com`.

## 3. Free vs Paid Pro vs Open Source Pro at a glance

| | Free ($0) | Pro (paid) | Open Source Pro (free) |
| --- | --- | --- | --- |
| Monitors | 50 | 100 | 20 |
| Minimum check interval | 5 minutes | 30 seconds | 60 seconds |
| Check locations | Checked from the nearest location, re-checked from another on failure | Choose from 3 (all 3 available) | Choose from 3 |
| Check types | HTTP, keyword, ping, TCP | Above + heartbeat (cron), DNS, visual (10 monitors · 30 min) | HTTP, keyword, ping, TCP, heartbeat (cron), DNS (no visual) |
| Alert channels | Email, Slack, Microsoft Teams, Discord, Telegram, app push | Above + SMS, webhooks, multi-step escalation | Email, Slack, Microsoft Teams, Discord, Telegram, app push, webhooks, PagerDuty (no SMS) |
| Status pages | 1 (`app.12hpy.com/status/<name>`, 12happy branding shown) | 3, custom domain | 3, custom domain |
| Status page email subscribers | 100 | 1,000 | 1,000 |
| History retention | 3 months | 12 months | 12 months (365 days) |
| Team users | 1 | 3 | 3 |
| API · MCP | 1 API key, MCP server | Unlimited API keys | Unlimited API keys, 120 requests/minute |
| Commercial use | Allowed | Allowed | Allowed |
| Price | $0, no card required | $15/month or $12/month billed yearly ($144/year), 14-day free trial (card required) | $0, renewed in 12-month terms upon approval |

Three things worth pointing out:

1. **The Free plan is 50 monitors, a 5-minute interval, and commercial use is allowed.** No card and no time limit.
2. **Email, Telegram, Slack, and Discord (plus Microsoft Teams and app push) alerts work on every plan.** **Webhooks are a Pro feature** (included in Open Source Pro as well).
3. **Double-location checking is the default.** If a check fails in one place, it is re-checked from another; the alert goes out only if that also fails. The console's Standard sensitivity re-checks about 25 seconds after the first failure, and switching to Sensitive alerts on the first failure.

The dedicated SSL-certificate monitor type exists only on the Agency plan. Neither paid Pro nor Open Source Pro has this dedicated type; an HTTP monitor tracks certificate expiry alongside the uptime check (with alerts 14, 7, and 1 days before expiry).

For reference, the Agency plan is 500 monitors, a 15-second interval, 24-month history, the dedicated SSL certificate monitor, and $39/month (billed yearly). It is outside the scope of this guide. Payments are handled by Paddle, and tax is separate.

## 4. How I set it up for VibeHacking

VibeHacking is an MIT-licensed repository with a Korean-language AI security curriculum and a browser wargame. GitHub Pages serves the docs and the wargame portal at `https://lsszz2100.github.io/VibeHacking/`.

**Monitor**

- Target: `https://lsszz2100.github.io/VibeHacking/`
- Type: HTTP, interval 60 seconds, location Default (checked from the nearest probe, re-checked from another on failure)
- Sensitivity: Standard, slow threshold 10,000 ms
- Currently 1 of 20 monitors in use

**Status page**

- URL: `https://app.12hpy.com/status/vibehacking` (name: VibeHacking Status, public)
- The one monitor above is connected; 1 of 3 status pages in use.

**README badge**

I added the code below to the header badge row of `README.md` and `README.ko.md`.

```markdown
[![Status](https://www.12hpy.com/badge/vibehacking.svg)](https://app.12hpy.com/status/vibehacking?utm_source=badge)
```

**Numbers from the console (2026-12-27)**

- Uptime over the last 24 hours: 100%, average response 121 ms, P95 193 ms
- HTTPS certificate expires 2027-02-26; alerts are scheduled 14, 7, and 1 days before expiry
- Response times are measured from New York, Amsterdam, and Tel Aviv, so they do not reflect the speed a visitor in Asia actually experiences. Treat them as a reference only.

## 5. Five-minute setup guide

### Step 0. Sign up (30 seconds)

Go to [app.12hpy.com/signup](https://app.12hpy.com/signup) and sign up with an email address or a Google account. The Free plan does not ask for a card, and you can turn on two-factor authentication.

### Step 1. Add a monitor (1 minute)

In the left menu, open **Monitors → Add monitor**.

- **What should we watch?**: the URL you want to monitor, for example `https://yoursite.com`.
- **Check type**: start with **HTTP**. Choose **Keyword** if a specific phrase must be on the page, **Ping** for a bare server response, **TCP** to check an open port, **DNS** to watch name resolution, or **Heartbeat** (cron) for a job that has to run on schedule.
- **Name**: something you will recognize in an alert at 3 a.m. "Shop: checkout" beats a bare URL.
- **How often**: **Every 5 minutes** on Free. Pro and Open Source Pro start at **Every minute** (30 seconds and 15 seconds are higher plans).
- **Where checks run from**: keep the default **Default (recommended)**. It checks from the nearest probe and re-checks from a different probe on failure. Choose Random to check from a different location each time, or Custom to check from every location you pick on every run.
- **Sensitivity**: **Standard** re-checks about 25 seconds after a failure and alerts only if that fails too; slow alerts after 3 consecutive failures. **Sensitive** alerts on the first failure.
- **Slow threshold**: 10,000 ms by default. Anything slower is recorded as degraded, not down.
- **Tell these channels**: tick the channels that should get alerts. If you have none yet, do Step 2 first and come back.

### Step 2. Create alert channels (1 minute)

Add channels under **Alert channels → Add channel**. The available types are Email, Slack, Microsoft Teams, Discord, PagerDuty, Telegram, Webhook, SMS, and Push.

- **Telegram**: add the bot `@twelevehappybot` to your group first, then enter the group's chat id.
- **Webhook** (Pro and Open Source Pro): sends JSON to your URL over HTTP POST. Events include `incident.opened`, `incident.closed`, `monitor.recovered`, `monitor.degraded`, `monitor.flapping`, `ssl.expiring`, `domain.expiring`, and `dns.changed`. Add a signing secret to verify requests with `X-Signature` (HMAC-SHA256), or set a custom header name and value. The payload format is in the [webhook docs](https://www.12hpy.com/docs/webhooks).
- **Email**: fine as a second channel, but easy to miss if it is the only one.

After creating a channel, click **Send a test** to confirm the test alert really arrives. Also check **Who hears about this** on the monitor's detail screen to make sure the channel is ticked there. Using two channels (for example, email plus Telegram or app push) is the safer setup.

### Step 3. Create a status page (1 minute)

Open **Status pages → New page**.

- The last part of the page name becomes the address: `app.12hpy.com/status/<name>`.
- Pick the monitors to show, and set each monitor's **public name**. Visitors only see the public name, status, and uptime — never the internal monitor name, URL, or error cause.
- You can choose between public, password-protected, and offline.
- Free gives you 1 page with the 12happy address and branding. Pro (including Open Source Pro) allows 3 pages with custom domains; add one CNAME record in DNS and HTTPS is set up automatically.
- Visitors can subscribe to updates by email (100 on Free, 1,000 on Pro).
- During an incident, post an **Announcement** on the page saying what you currently know and when the next update will come. Nothing reduces "is it just me?" messages like this.

### Step 4. Add a badge (1 minute)

Paste your status page URL into the [status badge generator](https://www.12hpy.com/tools/status-badge) and it builds the Markdown, HTML, or image URL for you. The direct format is:

```text
https://www.12hpy.com/badge/<page-name>.svg
```

You can append options with `?` and `&`.

| Option | Value | What it does |
| --- | --- | --- |
| `type` | `uptime` | Show uptime instead of status |
| `period` | `7d`, `30d`, `90d` | Uptime window (default 30 days) |
| `component` | component name | Show only one component from your status page |
| `label` | your text | Text on the left side of the badge |
| `style` | `flat-square` | Square-cornered style |

For example, a 30-day uptime badge looks like this:

```markdown
[![Uptime](https://www.12hpy.com/badge/vibehacking.svg?type=uptime&period=30d)](https://app.12hpy.com/status/vibehacking?utm_source=badge)
```

The badge only exposes information that is already visible on the public status page. A password-protected page shows `private`. The badge itself refreshes within a minute, but GitHub caches README images, so it can take a few more minutes to show up.

### Step 5 (optional). Terminal, API, and MCP

**CLI — no account and no API key needed**

```bash
npx 12happy check https://example.com        # one check from all 3 locations
npx 12happy check https://example.com --json # JSON for scripts
```

Exit code 0 means every location is healthy, 1 means at least one location failed, and 2 means the check itself could not run. That makes it a good fit for post-deploy verification or a CI step. More on the [CLI page](https://www.12hpy.com/cli).

**API — included in every plan**

Create a key under **API keys → Create key** in the console and choose its scopes (a read-only key is possible). The full key value is shown only once, when you create it.

```bash
curl -H "Authorization: Bearer mon_live_..." https://be.12hpy.com/v1/organizations/me/monitors
```

The API limit shown in this account's console is 120 requests per minute.

**MCP server — from Claude, Cursor, or VS Code**

```bash
claude mcp add 12happy -e TWELVEHAPPY_API_KEY=mon_live_... -- npx -y 12happy-mcp
```

Node.js 20 or later is required. The tools cover listing monitors, status, and uptime; creating, editing, and pausing monitors; and starting maintenance windows. More on the [MCP page](https://www.12hpy.com/mcp).

### Step 6. Confirm that alerts actually arrive

A test alert only proves the channel is alive. To see whether the monitor catches an outage, create an HTTP monitor for an address that does not exist on your site (for example, `https://yoursite.com/monitoring-test-404`) and then delete it. The 404 triggers a re-check from another location, and once confirmed an alert arrives. At the Free plan's 5-minute interval, it shows up within a few minutes.

## 6. What I found after using it

### Good

1. **Few false positives.** Double-location checking is the default, and Standard sensitivity re-checks once about 25 seconds after a failure. Fewer 3 a.m. wake-ups over a network blip.
2. **Wide range of alert channels.** Email, Slack, Microsoft Teams, Discord, Telegram, PagerDuty, app push, and webhooks. Webhooks support an HMAC-SHA256 signature and custom headers, which makes them easy to hook into internal automation.
3. **The status page is wired to the monitors automatically.** A confirmed incident shows up on the page, and it closes itself when the service recovers. The only thing written by hand is the incident announcement.
4. **The free plan's terms are realistic.** 50 monitors, a 5-minute interval, commercial use allowed, no card required. One API key and the MCP server are included from Free.
5. **The CLI is lightweight.** `npx 12happy check` checks from three locations with no account or API key and returns an exit code, which is handy for CI or a post-deploy check.
6. **The open-source application process is clean.** The official page says there are no strings attached, and in practice it took only a few emails from application to approval.

### Drawbacks

1. **English-only UI.** Both the website and the console are in English — there is no Korean interface (the site itself adds only German and Portuguese). If English isn't comfortable for you, setting up alert channels or a status page for the first time can be a hurdle.
2. **Only three check locations: New York, Amsterdam, and Tel Aviv.** Tel Aviv is in West Asia, so there is no East Asia region. Response times don't match what visitors in Korea experience — use them to watch trends, not as a literal SLA figure.
3. **Everything is in UTC.** The console, alerts, and status page all use UTC, so you'll be converting times yourself to read incident times in local time (Korea is UTC+9).
4. **Open Source Pro is not the same as paid Pro.** It gives 20 monitors and a 60-second interval (paid Pro: 100 monitors, 30 seconds), and it leaves out visual monitors and SMS. The dedicated SSL certificate monitor type isn't on paid Pro either — it is Agency-only (the console showed "Not on your plan" for it here too). On both paid Pro and Open Source Pro, the HTTP monitor tracks certificate expiry, so the 14/7/1-day expiry alerts were scheduled as expected.
5. **Free's 5-minute check can miss shorter outages.** The official blog acknowledges this too. Paid Pro runs at 30 seconds and Agency at 15 seconds.
6. **Console labels sometimes disagree.** The location column in the monitor list showed AMS while the detail banner said "Default · New York", so it was confusing which probe actually ran the check. The 12happy team confirmed that the check really runs from New York, that the location label in the list is a display bug, and that it has been put on their fix list. There was no functional impact.
7. **12happy branding on the status page can only be removed on Agency.** Pro (including Open Source Pro) keeps "Status page by 12happy" at the bottom even with a custom domain.

## 7. Who it fits

- **Personal blogs, side projects, docs and demo sites**: Free is enough. 5-minute interval, 50 monitors, 1 status page, commercial use allowed.
- **Teams that need to catch outages shorter than 5 minutes, or need a custom-domain status page, webhooks, SMS, or escalation**: Pro ($12/month billed yearly).
- **Public repositories with a commit in the last 90 days and no paid edition**: apply to the Open Source Program first — it's the sensible place to start.

## 8. Application email example

Create the account first, then send this from the same email address to `support@12hpy.com`.

```text
To: support@12hpy.com
Subject: Open source plan application — <project> (<stars>★, <license>)

Hi 12happy team,

I'd like to apply for the 12happy open source plan.

- Repository: https://github.com/<owner>/<repo> (MIT, <N> stars)
- 12happy account email: <email you signed up with>
- What I want to watch: https://<project site>/ (HTTP checks every 60 seconds), and <docs / registry / API endpoints>
- One line on the project: <what it is and who uses it>

Thanks,
<name>
```

If your repository still contains wording that suggests a paid edition or paid hosting, reviewers will point that out first. VibeHacking was approved after I cleaned up the wording in its old paid-edition docs and launch materials. If you don't have a paid edition, stating that clearly in your README makes the review faster.

## 9. Links

- 12happy home (check status without an account): [www.12hpy.com](https://www.12hpy.com/)
- Sign up: [app.12hpy.com/signup](https://app.12hpy.com/signup)
- Pricing: [www.12hpy.com/pricing](https://www.12hpy.com/pricing)
- Open Source Program: [www.12hpy.com/open-source](https://www.12hpy.com/open-source)
- Free status page info: [www.12hpy.com/free-status-page](https://www.12hpy.com/free-status-page)
- Status badge generator: [www.12hpy.com/tools/status-badge](https://www.12hpy.com/tools/status-badge)
- Webhook docs: [www.12hpy.com/docs/webhooks](https://www.12hpy.com/docs/webhooks)
- MCP server: [www.12hpy.com/mcp](https://www.12hpy.com/mcp)
- CLI: [www.12hpy.com/cli](https://www.12hpy.com/cli)
- Step-by-step setup post (English): [www.12hpy.com/blog/how-to-monitor-website-uptime](https://www.12hpy.com/blog/how-to-monitor-website-uptime)
- VibeHacking status page: [app.12hpy.com/status/vibehacking](https://app.12hpy.com/status/vibehacking)
- VibeHacking repository: [github.com/lsszz2100/VibeHacking](https://github.com/lsszz2100/VibeHacking)
- Korean version of this guide: [docs/monitoring-12happy-ko.md](monitoring-12happy-ko.md)

---

**Disclosure**: The author of this guide, Sangseon Lee ([github.com/lsszz2100](https://github.com/lsszz2100)), received the 12happy Pro plan free for 12 months for the VibeHacking project through the 12happy Open Source Program. 12happy did not place any conditions on the content of this guide, and the drawbacks are listed above as written.
