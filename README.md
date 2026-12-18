<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.svg">
  <img src="docs/logo-light.svg" width="64" height="64" alt="OmenWatch logo">
</picture>

# OmenWatch

A lightweight, self-hosted threat intelligence dashboard. OmenWatch polls the
RSS and Atom feeds you choose, scores each item's severity, pulls out CVEs,
IP addresses, hashes and emails, tags vendors and threat actors, and shows it
all in one browser dashboard that updates live. Everything stays on your
server: SQLite files on disk, no cloud service, and it installs and runs without
internet access. Everyone signs in, with a team password to view and a
separate Settings password to change things. **It ships with zero pre-loaded sources**, so a
fresh install shows exactly what you configure.

> **OmenWatch was called Pantomath** until version 2.0. Installing OmenWatch
> over Pantomath keeps everything; see [Upgrading](#upgrading).

![OmenWatch dashboard](docs/screenshots/dashboard.png)

**Documentation:** [user guide](docs/user-guide.md) ·
[administration](docs/administration.md) ·
[how it works](docs/how-it-works.md) · [API](docs/api.md)

> Screenshots use made-up sample data: no real vendors, threat actors or
> incidents, CVE numbers in the CVE-2099 range, and IP addresses from the
> ranges reserved for documentation.

## What it does

- **Affects us.** Tell OmenWatch what you run (Settings, Our stack: your
  firewalls, switches, hypervisors, UPS and cooling management, remote
  access tools…) and every item that mentions one is marked **Affects us**,
  including items already stored. The dashboard opens with a banner saying
  how many items affect your stack and whether any are being exploited.
- **Exploited.** OmenWatch downloads CISA's Known Exploited Vulnerabilities
  catalog once a day and marks every item that mentions a CVE on it as
  **Exploited**, with the date CISA added it, CISA's deadline for fixing
  it, and whether it's been used by ransomware. That's evidence of real
  attacks, not a keyword guess. Webhooks can be limited to items that affect
  your stack, or to exploited vulnerabilities, so alerts stay worth reading.
- **Sign-in.** A team password to view and the Settings password to manage.
  "Remember this device" keeps the wall screen and your own computer signed
  in for 90 days, sign-ins survive restarts, and Settings lists every
  signed-in device so you can sign any of them out. API keys let scripts
  read the data.
- **Dashboard.** What needs attention now: Critical and High items by published
  date, what's new since you last looked, indicators found this week,
  source health with the actual error for any failing feed, and a per-day
  chart. Switch between 24 hours, 7, 30 and 90 days.
- **Live feed.** A dense list you can filter by keyword, severity, source,
  category and date, with a detail panel for the selected item: its
  indicators with copy buttons, related items that share an indicator, and
  one click through to everything else that mentions it. New items are marked
  until you open them (or press Mark all as read); the counts update as you
  read, in every open tab. Keyboard: `J`/`K` move, `O` opens the
  original, `S` saves, `Esc` closes the panel.
- **Indicators.** Every extracted CVE, IP address, hash and email with how
  often it was mentioned, by how many sources, the highest severity it
  appeared with, and when it was first and last seen. Select some or all,
  then copy them, export a CSV, or download a plain-text blocklist for your
  firewall or EDR. The activity calendar narrows everything to one day.
- **IOC database.** A second tab for indicators published *as* indicators:
  from IOC feeds (any plain-text or CSV list at a URL, a public one, a
  vendor's or an internal mirror, tested before you save it) and from your
  team (by hand, pasted or from a CSV). Each value is stored once with every
  source that reports it, an explainable confidence, threat context and an
  expiry, so stale infrastructure ages out. Mark false positives, keep an
  allowlist of what must never be blocked, and look up to 1,000 values at
  once. SIEMs, firewalls and scripts use the same data through a small
  versioned lookup API (`/api/v1`: lookup, export with incremental `since`,
  health) with their own **SIEM keys**, which can't reach anything else.
  Built-in readers for ThreatFox, URLhaus, MalwareBazaar, Feodo Tracker,
  SSLBL and the AbuseIPDB blacklist, plus one-click presets for other public
  lists (C2IntelFeeds, OpenPhish, Emerging Threats, IPsum…); promote values
  from the news with one click; see which indicators your SIEMs actually looked up, and which
  articles mention each one.
  It lives in its own database file, so a large import never slows the
  dashboard.
  For **Wazuh**, a ready-made integration raises a Wazuh alert when a hash,
  IP, domain, URL or email sender in an alert is a known indicator:
  [wazuh-omenwatch-integration](https://github.com/dzidulajubilee/wazuh-omenwatch-integration).
- **Sources.** Health at a glance: healthy and failing counts, last
  successful poll, items today, response time, and *why* a feed is failing
  ("HTTP 404 Not Found", "URL returned a web page, not an RSS/Atom feed",
  "no response from the server within 15s"). Test a feed before saving it.
- **Analytics.** Items published per day by severity, the severity mix
  compared with the previous period, top sources, when items get published
  (weekday by hour), the most mentioned vendors and threat actors,
  categories and indicator counts, over 7, 30 or 90 days or 12 months.
- **Settings** are split into sections (Collection, Our stack, Exploited
  vulnerabilities, IOC feeds, Allowlist, Alerts, Storage, Backup and restore,
  Appearance, Security), one at a time.
- **Search.** The search box in the header takes a CVE, IP address, hash or
  email straight to it; anything else filters the Live feed. Press `/` to
  jump to it.
- **Wall screens.** The header shows **Not updating** in red if no data has
  arrived for two minutes, so a frozen screen never looks like a quiet day.
- **High severity, Vulnerabilities, Malware, Ransomware, Saved, Vendors and
  Threat actors** all use the Live feed's list and detail panel, with a
  summary (new since you last looked, last 24 hours, high severity) and the
  CVEs, vendors and actors most mentioned on that page, one click away.
- **Also:** webhook alerts, browser notifications, light and dark themes, a
  phone layout, backup and restore, and an optional retention limit.

## Screenshots

| | |
|---|---|
| ![Live feed with the detail panel open](docs/screenshots/live-feed.png) | ![Indicators with a selection and a drill-down](docs/screenshots/indicators.png) |
| **Live feed.** Dense list, the "last looked" line, and a detail panel showing what each indicator is linked to. | **Indicators.** Table, selection and export, drill-down, calendar. |
| ![Sources with health and failure reasons](docs/screenshots/sources.png) | ![Testing a feed before adding it](docs/screenshots/add-source.png) |
| **Sources.** Health, last success, response time, why a feed fails. | **Add source.** Test the feed before saving. |
| ![The sign-in page](docs/screenshots/sign-in.png) | ![Settings: Security](docs/screenshots/settings-security.png) |
| **Sign-in.** Team password to view, Settings password to manage. | **Settings, Security.** Team password, signed-in devices, API keys. |
| ![Affects us with an exploited item selected](docs/screenshots/affects-us.png) | ![Settings: Our stack](docs/screenshots/settings-stack.png) |
| **Affects us.** Critical items, with the reasons for their priority. | **Settings, Our stack.** What you run, and how many items mention each. |
| ![Critical and high with an item selected](docs/screenshots/high-severity.png) | ![Settings: exploited vulnerabilities](docs/screenshots/settings.png) |
| **Critical and high.** Same list and panel as the Live feed, plus what's most mentioned. | **Settings, Exploited vulnerabilities.** CISA's catalog, updated daily. |
| ![IOC database with an indicator open](docs/screenshots/ioc-database.png) | ![Analytics](docs/screenshots/analytics.png) |
| **IOC database.** Look-ups, sources and confidence, and the articles an indicator appears in. | **Analytics.** Volume, severity mix, top sources, publishing times. |
| ![Light theme](docs/screenshots/dashboard-light.png) | |
| **Light theme.** | |

![Phone layout: dashboard and Live feed](docs/screenshots/phone.png)

## How items are rated

Every item gets a **priority**: Critical, High, Medium or Low. OmenWatch works
it out itself (`omenwatch/news/priority.py`); nothing is sent to an
outside service. Three signals go in:

- **Wording.** The title, the feed summary and the opening of the article
  are searched as whole words (`scoring.py`); menus, sidebars and the rest
  of the page are not. Serious wording means exploitation (zero-day,
  "actively exploited", "exploited in the wild"…) or a serious flaw (RCE,
  remote code execution, "critical vulnerability"…) in an article that names
  a CVE. It needs the title, or two mentions in the text. Vulnerability
  words: a CVE number, vulnerability, ransomware, APT, breach, malware,
  phishing, backdoor, supply chain, data leak.
- **Exploited.** The article is about a CVE on CISA's Known Exploited
  Vulnerabilities catalog (the CVE is in the title, or the article names at
  most three CVEs).
- **Affects us.** It names something on Our stack.

| | Doesn't mention our stack | Mentions our stack |
|---|---|---|
| Exploited (on CISA's list) | High | **Critical** |
| Wording: serious flaw | High | **Critical** |
| Wording: vulnerability words | Medium | High |
| Anything else | Low | Medium |

So anything exploited is at least High, mentioning your stack raises an item
one level, and Critical always means *something you run, with confirmed
exploitation or a serious flaw*. Every item shows why it got its priority
("Exploited: CVE-… on CISA's list", "Affects us: FortiGate", "Wording:
mentions “zero-day”"). Priorities are worked out again automatically when Our
stack or the catalog changes. To change the wording rules, edit the lists in
`scoring.py`, then run `sudo omenwatch-admin rescore` to see what would
change, and add `--apply` to save it.

## Requirements

- Linux on x86_64 with systemd. The package is tested on Ubuntu 18.04 to
  26.10 (`scripts/test-ubuntu-matrix.sh`).
- Nothing else: the package brings its own Python 3.13 with every
  dependency installed, so it needs no system Python and no internet access.
- nginx only if you want HTTPS through `omenwatch-admin setup-https`, which
  installs it for you.

## Install

Build the package from the repository, then install it:

```bash
sudo apt install git curl
git clone https://github.com/dzidulajubilee/OmenWatch.git
cd OmenWatch
./build.sh deb                                  # -> dist/omenwatch_<version>_amd64.deb
sudo apt install ./dist/omenwatch_*_amd64.deb
```

`build.sh` downloads the pinned Python build once (checked against its
SHA-256) into `installer/.cache/` and installs the dependencies into it from
the wheels in `installer/wheelhouse/`. `sudo dpkg -i` works as well as
`sudo apt install ./…`.

If you copy a ready-made `.deb` onto a server instead, check its
`sha256sum` against the published one first. A truncated download fails
halfway through unpacking.

The installer:
- prints a one-time **setup code** at the end: the first-run page needs it
  (see First steps)
- creates a dedicated unprivileged `omenwatch` system user
- puts its private Python in `/opt/omenwatch/python` (nothing is built or downloaded)
- installs, enables and starts the `omenwatch` systemd service

## First steps

1. *Recommended:* `sudo omenwatch-admin setup-https`, so the first password
   is never sent over plain HTTP (see Security notes).
2. Open `http://<server>:7373`. The **Welcome to OmenWatch** page asks for
   the **setup code** printed at the end of the installation (show it again
   with `sudo omenwatch-admin setup-code`) and a new **Settings password**.
   Without the code nobody else on the network can claim a fresh install.
3. Save the **recovery code** it shows once: it resets the Settings password
   from the sign-in page if the password is ever lost.
4. In **Settings, Security**, set a **team password** for everyone who only
   needs to view OmenWatch. On the wall screen, sign in with it and tick
   "Remember this device".
5. In **Settings, Our stack**, list what you run; check **Settings, Exploited
   vulnerabilities** downloaded CISA's catalog.
6. Click **+ Add source**, paste an RSS or Atom URL, **Test feed**, then
   **Add source**. Polling starts immediately.

The [user guide](docs/user-guide.md) covers every page; the
[administration guide](docs/administration.md) covers running the server.

## Security notes

- **Everyone signs in.** The team password lets people view; the Settings
  password also signs people in and is still needed to change settings and
  sources. The two can't be the same. Only the sign-in page itself loads
  without a session; every data endpoint and the live WebSocket refuse
  signed-out requests.
- Sign-ins are stored in the database as hashes (never the token itself), in
  an HttpOnly, SameSite=Strict cookie that's also marked Secure over HTTPS.
  "Remember this device" lasts 90 days since last use; otherwise a sign-in
  ends when the browser closes or after 12 idle hours. Repeated wrong
  passwords lock out that address for a minute.
- **Settings, Security** lists signed-in devices (sign out any of them, or
  all others at once) and creates **API keys** for scripts
  (`Authorization: Bearer …`). A key can read everything but change nothing.
  Changing the team password signs out everyone who used the old one.
- OmenWatch listens on **all interfaces, port 7373**, and over plain HTTP
  passwords cross the network readable. On anything but a trusted network,
  run `sudo omenwatch-admin setup-https` to put nginx with a self-signed
  certificate in front of it (it can also bind OmenWatch to localhost only).
- Feed URLs never appear in the viewer parts of the API, because they
  sometimes contain API keys. The Our stack list is only available in
  Settings; items show which entry they matched.
- OmenWatch downloads CISA's catalog from `www.cisa.gov` once a day. Turn
  that off, or point it at an internal copy, under Settings, Exploited
  vulnerabilities.
- **First run** needs the one-time setup code from the server, so nobody else
  on the network can claim a fresh install. It's stored as a hash (plus a
  file only the service user and root can read) and deleted once used.
- **Forgot the Settings password:** use the recovery code on the sign-in page
  ("Forgot the Settings password?"), or on the server run
  `sudo omenwatch-admin reset-settings-password`, which asks for the new
  password in the terminal. Either way, devices signed in with the old
  password are signed out.
- **Lost device or leaked password:** `sudo omenwatch-admin sign-out-everyone`
  (add `--api-keys` to revoke API keys too), then change the passwords.
- Already behind an authenticating reverse proxy (SSO)? Set
  `OMENWATCH_OPEN_DASHBOARD=1` in the service environment to turn OmenWatch's
  own sign-in off.

## Configuration

Almost everything is managed in the UI:

- **Sources**: add (with a feed test), edit, pause, resume and remove; export
  and import the list as JSON; **Refresh all now** polls every enabled
  source immediately.
- **Deep extraction** (Settings, on by default) fetches each new article's
  full page, not just the RSS teaser, because real indicators are rarely in
  the summary.
- **Webhook alerts** (Settings): a POST to any URL when a new item matches a
  keyword, a source and/or a minimum severity, with a test button.
- **Desktop notifications** (Settings): browser notifications above a
  severity you choose, while a dashboard tab is open.
- **Retention** (Settings): nothing is deleted unless you set a limit.
- **Reprocess stored items** (Settings): re-runs severity scoring, tagging and
  indicator extraction on everything already stored, without re-fetching.
- **Backup and restore** (Settings): download the SQLite file, or restore one.

Data lives in `/var/lib/omenwatch/omenwatch.db`. Source icons are fetched once
and cached next to it.

To change the port:

```bash
sudo systemctl edit omenwatch.service
# [Service]
# Environment=OMENWATCH_PORT=8080
sudo systemctl restart omenwatch
```

Want a starter set of feeds on a fresh install (for example, for a fleet of
servers)? Add them to `config/feeds.json` before building the package. It is
only read when the database has no sources at all.

## Upgrading

**From Pantomath (1.x) to OmenWatch 2.0:** install the OmenWatch package
the same way. It removes the `pantomath` package and moves everything over:

- data from `/var/lib/pantomath` to `/var/lib/omenwatch` (`pantomath.db`
  becomes `omenwatch.db`; `ioc.db` keeps its name);
- an HTTPS setup: the certificate becomes `/etc/nginx/ssl/omenwatch.crt`,
  and the nginx site and the loopback-only override are renamed;
- the service is now `omenwatch`, and the command `omenwatch-admin`.

The 2.0 package also brings its own Python, so the old Python environment in
`/opt/omenwatch/venv` is removed during the upgrade and nothing is downloaded.
Both databases are updated in place the first time the service starts; the
first start after the upgrade can take a few seconds longer while I index the
indicators already stored in your articles.

Sign-in, Settings and SIEM keys keep working (keys still start with `pms_` and
`pmk_`). Everyone signs in once more, because the sign-in cookie has a new
name. A SIEM that checks Pantomath's certificate needs the renamed file
`/etc/nginx/ssl/omenwatch.crt`; it is the same certificate.

Install the new package over the old one with `sudo apt install ./omenwatch_<version>_amd64.deb`. Your data and
settings are kept, and any database changes are applied automatically when
the service starts. Then:

1. **Settings, Storage, Reprocess all**, if the new version improves detection
   (0.4.5 fixed tagging and severity scoring; 0.8.0 tightened the wording
   rules). Items stored earlier keep their old rating until you do this.
2. **Hard-refresh** the browser once (Ctrl+Shift+R).
3. **Upgrading to 0.8.0 turns on sign-in.** Sign in with the Settings
   password, then set a team password in Settings, Security and sign the wall
   screen in with "Remember this device".
4. **0.8.1**: nothing to do, unless the install never had a Settings
   password (then use `sudo omenwatch-admin setup-code`).
5. **0.9.0**: if you ran `sudo omenwatch-admin setup-https` before, run it
   again: earlier versions left nginx's default site active, so plain
   `http://` showed the nginx welcome page instead of redirecting to HTTPS.

## Operating

```bash
sudo systemctl status omenwatch
sudo systemctl restart omenwatch
sudo journalctl -u omenwatch -f
```

Admin commands (run on the server):

```bash
sudo omenwatch-admin setup-code                 # the one-time first-run code
sudo omenwatch-admin reset-settings-password    # set a new Settings password here
sudo omenwatch-admin sign-out-everyone          # end every sign-in (--api-keys: keys too)
sudo omenwatch-admin setup-https                # nginx with HTTPS in front
```

Uninstall but keep data: `sudo apt remove omenwatch`. Remove everything,
including data: `sudo apt purge omenwatch`.

## Building and development

```bash
./build.sh deb        # Debian/Ubuntu package, needs only dpkg-deb

make dev              # venv/ with an editable install and dev tools
source venv/bin/activate
make run              # http://localhost:7373, data in ./data/
make test             # the pytest suite
```

How it fits together, and why things are the way they are:
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Contributor guide:
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Known limitations

- **Severity** is a keyword heuristic for triage, not CVSS or EPSS. Keywords
  live in `omenwatch/news/scoring.py`.
- **Vendor and threat-actor tags** come from curated name lists
  (`omenwatch/news/tagging.py`), and indicators are pattern-matched.
  Both are fast and predictable, but they aren't NLP.
- **Our stack** matches names in each item's title and summary only, not the
  full article page, so an article that mentions your product only deep in
  the text isn't marked. Vendor names are reliable; exact product versions
  are not, because articles name them inconsistently.
- **CISA's catalog is deliberately narrow**: a CVE that isn't on it may still
  be exploited, just not confirmed by CISA yet.
- **Read state** ("new since you last looked", opened items, Mark all as read)
  is kept per browser.
- Items stored before 0.8.0 show "Wording rated high" (or medium) instead of
  the exact phrase until they're reprocessed. There are no user accounts.
- **Source health history** (last success, failing since, response time)
  starts recording once you run 0.6.0 or later.
- **RSS only shows recent items.** OmenWatch builds up history from the day
  you add a source; it can't fetch what a feed no longer lists.
- **Desktop notifications** only fire while a dashboard tab is open.
  Webhooks work without a browser.

## Changelog

**2.0.2** — Far fewer High items. Too many articles were rated High, often
because of one word somewhere on the page.
- **I rate the article, not the page.** Only the title, the summary and the
  opening of the article count. Menus, sidebars and "related stories" are
  left out, so a site with "Ransomware" in its menu no longer makes every
  article High.
- **High means something to act on:** exploitation, or a serious flaw in an
  article with a CVE. Ransomware, malware, breach and APT now rate Medium;
  they're topics, not urgency.
- **The title counts more.** One passing mention in the text is Medium; the
  title, or two mentions, make it High.
- **Patch roundups no longer turn High** just because one of their many CVEs
  is on CISA's list. That only counts when the article is about that CVE.
- **Ready-made IOC feeds.** Add IOC feed now has a **Start from** list: the
  six built-in readers plus eleven public lists I've checked, such as
  C2IntelFeeds, ThreatView's Cobalt Strike C2 list, OpenPhish, Emerging
  Threats and IPsum. Picking one fills in the form; test it, then add it.
  Noisy lists (scanners, brute force, Tor exits) sit under "Use with care".
- **Versions on Our stack.** Each entry can hold the versions you run and
  when you last updated. They show on the items it marks, to help you
  decide; they never change a priority.
- **The Exploited badge counts CVEs,** not articles, so five stories about
  one exploited flaw count once.
- **`omenwatch-admin rescore`** shows how many articles would change
  priority, with examples, before anything is saved. Add `--apply` to save
  it, and `--fetch` to re-read the article pages first.

**2.0.0** — I renamed Pantomath to OmenWatch and rebuilt a lot underneath it.
- **The upgrade is automatic.** Installing OmenWatch over Pantomath moves your
  data, HTTPS setup and service across (see Upgrading). SIEM keys, API keys
  and `/api/v1` keep working unchanged.
- **New interface.** I redesigned every screen. The dashboard now leads with
  a Sightings chart of what arrived and when, and a "last looked" line marks
  where new items start in every list.
- **Correlation.** An article's detail panel shows whether each indicator is
  in your IOC database or on CISA's exploited list, and how many other
  articles mention it. It also lists the related articles, ranked by what
  they share. An indicator in the IOC database shows the articles it appears
  in and what is mentioned alongside it.
- **One package for every Ubuntu.** The `.deb` carries its own Python 3.13,
  needs no system Python and no internet access, and I test it on Ubuntu
  18.04 to 26.10 (`scripts/test-ubuntu-matrix.sh`).
- **Monitoring.** `GET /api/health` for uptime checks and `GET /metrics` for
  Prometheus (see the API reference).
- **Faster SIEM lookups.** With a million indicators, a single lookup answers
  in about 7 ms and a batch of 1,000 in about 110 ms (95th percentile).
  Importing indicators is about 50% faster, and memory stays under
  250 MB with 20 clients.
- **Safer article fetching.** The address an article link points to is now
  checked where the connection is made, which closes a DNS-rebinding gap.
- Only the three newest pre-restore safety copies are kept.
- Database changes now run as numbered migrations.

**0.9.0** — Installation fixes. Install and upgrade with `sudo apt install
./omenwatch_<version>_amd64.deb`, which also installs `python3-venv`
(`dpkg -i` left a fresh server half-installed). The package bundles wheels
for Python 3.10 to 3.14, so it installs offline on Ubuntu 26.04 too.
`omenwatch-admin` run without sudo says to use sudo instead of hanging after a
traceback, and a damaged database no longer hangs it or the service.
`setup-https` really disables nginx's default site, and the installer and
`setup-code` show the HTTPS address once it's set up. Upgrades no longer keep
code removed from a release; the program files belong to root; `apt remove`
takes the `omenwatch-admin` command with it (data is kept), and `apt purge`
also removes OmenWatch's nginx site and restores the default one. RPM
packaging is dropped.

**0.8.1** — First-run setup needs a one-time setup code printed by the
installer (`omenwatch-admin setup-code` shows it again), so nobody else can
claim a fresh install. "Forgot the Settings password?" on the sign-in page
resets it with the recovery code. `omenwatch-admin reset-settings-password`
now sets the new password in the terminal (`--clear` goes back to first-run
setup and signs everyone out), and `sign-out-everyone` is new; admin commands
run as the service user so they can't leave root-owned database files.
Webhook messages say why an item matters (Affects us, Exploited). New
documentation: user guide, administration guide, how it works, API reference.

**0.8.0** — Sign-in for the whole dashboard: team password to view, Settings
password to manage, a sign-in page, sessions stored (hashed) so they survive
restarts, "remember this device" for 90 days, signed-in devices and API keys
in Settings, Security. New priority scale: Critical (our stack plus an
exploited or serious flaw), High, Medium, Low, with the reason shown on every
item; the bare word "critical" no longer rates High. Opening an item marks it
read at once and every "new" count updates without a refresh (Mark as unread
too); the sign-in page no longer counts as a visit.

**0.7.0** — "Our stack": list what you run and every item that mentions it
is marked Affects us, stored items included. CISA's Known Exploited
Vulnerabilities catalog, downloaded daily (or from an internal copy): items
with a CVE on it are marked Exploited, with CISA's dates. New Affects us and
Exploited pages, a dashboard banner, Live feed filters, markers in every
list and the detail panel, and webhook options to alert only on these.
Settings shows one section at a time. README explains how items are rated.

**0.6.1** — High severity, Vulnerabilities, Malware, Ransomware, Saved,
Vendors and Threat actors redesigned on the Live feed's list and detail
panel, with a summary strip, "most mentioned here" and a filter. Settings
redesigned: sections with a side menu, clearer wording, keyboard-accessible
switches. Themed checkboxes, forms and tables (no more white boxes in dark
mode). Indicators: the calendar now counts distinct indicators, the same
unit as the table and the tab counts, so the numbers match (the tooltip
also gives the number of articles); First seen and Last seen are all-time
even when a day is selected; the drill-down lists when OmenWatch saw each
article.

**0.6.0** — Redesigned Live feed (dense list, detail panel, unread markers,
source and category filters, keyboard shortcuts), Indicators (table with
mentions, sources, severity and first/last seen; selection, copy, CSV and
blocklist export; "seen alongside"; calendar kept), Sources (health summary,
last success, failing since, response time, per-source feed test) and a
new Analytics page. Feed test before saving a source. Items that arrive in
the same poll are listed newest-published first.

**0.5.0** — New look (IBM Plex Sans, higher contrast, severity shown with
label and shape), grouped navigation with a phone drawer, header search,
failing-source and "Not updating" indicators, new dashboard. Counts follow
each item's published date.

**0.4.5** — Broken feeds now show why they fail instead of "ok"; feed
fetches time out instead of stalling every source; vendor, actor and
severity keywords match whole words ("intelligence" no longer tags Intel,
"source" no longer scores as RCE).
