# OmenWatch user guide

How to use OmenWatch day to day: reading the feed, finding what affects
you, working with indicators, and (for administrators) managing sources,
settings and alerts.

Installing and running the server is covered in
[administration.md](administration.md). How OmenWatch works inside, and
every rule it applies, is in [how-it-works.md](how-it-works.md).

**Contents**

1. [Signing in](#1-signing-in)
2. [Finding your way around](#2-finding-your-way-around)
3. [Priority, markers and reasons](#3-priority-markers-and-reasons)
4. [Dashboard](#4-dashboard)
5. [Affects us and Exploited](#5-affects-us-and-exploited)
6. [Live feed](#6-live-feed)
7. [Critical & high, Vulnerabilities, Malware, Ransomware, Saved](#7-critical--high-vulnerabilities-malware-ransomware-saved)
8. [Vendors and Threat actors](#8-vendors-and-threat-actors)
9. [Indicators](#9-indicators)
10. [IOC database](#10-ioc-database)
11. [Analytics](#11-analytics)
12. [Search](#12-search)
13. [Sources (administrators)](#13-sources-administrators)
14. [Settings (administrators)](#14-settings-administrators)
15. [Alerts: desktop notifications and webhooks](#15-alerts-desktop-notifications-and-webhooks)
16. [Setting up a wall screen](#16-setting-up-a-wall-screen)
17. [Using the API](#17-using-the-api)
18. [Keyboard shortcuts](#18-keyboard-shortcuts)
19. [Questions and problems](#19-questions-and-problems)

---

## 1. Signing in

Everyone signs in. There are two passwords:

| Password | Who has it | What it allows |
|---|---|---|
| **Team password** | Everyone who uses OmenWatch | Viewing everything: feeds, indicators, analytics, Affects us, Exploited |
| **Settings password** | Whoever manages OmenWatch | Everything the team password allows, plus Settings and Sources |

Type either one on the sign-in page. Signing in with the Settings password
also unlocks Settings straight away; otherwise Settings asks for it when you
open it (and stays unlocked for an hour).

**Remember this device** keeps you signed in for 90 days since you last
used OmenWatch. Use it on the wall screen and your own computer, never on a
shared machine. Without it you stay signed in until you close the browser
(or after 12 hours without using it).

**Signing out:** the door icon at the right of the header. An administrator
can also sign any device out from Settings, Security.

**If your session ends** (it expired, or someone signed the device out), the
sign-in page appears with "Your session has ended". Sign in again and carry
on.

**Forgot a password?**

- *Team password:* ask whoever manages OmenWatch.
- *Settings password:* on the sign-in page, choose **Forgot the Settings
  password?** and enter the recovery code you saved when OmenWatch was set up.
  You choose a new password and get a new recovery code (each code works
  once). If the recovery code is lost too, an administrator can set a new
  password on the server; see [administration.md](administration.md#5-admin-commands).

Five wrong attempts from the same computer lock that computer out for a
minute.

## 2. Finding your way around

**Header** (top of every page):

- **Search box**: see [Search](#12-search). Press `/` to jump to it.
- **"N sources failing"**: shown only when some feeds can't be read. Click
  it to see why.
- **Live status**: *Live · updated 5 s ago* while data is flowing,
  *Reconnecting* if the live connection drops, and **Not updating** in red
  if nothing has arrived for two minutes. On a wall screen, "Not updating"
  means don't trust the screen until it recovers.
- **Moon button**: light or dark theme (remembered in this browser).
- **Door button**: sign out.
- **+ Add source**: add a feed (administrators).

**Sidebar**, grouped:

- *Overview*: Dashboard, Affects us, Exploited, Live feed, Critical & high
- *Investigate*: Indicators, IOC database, Vulnerabilities, Malware, Ransomware
- *Intelligence*: Threat actors, Vendors, Sources
- *Workspace*: Saved
- *System*: Analytics, Settings

Numbers next to sidebar entries: **Live feed** shows how many items are new
since you last looked; **Affects us** and **Exploited** show how many items
were published in the dashboard's current time range; **Sources** shows how
many feeds are failing.

**On a phone** the sidebar opens from the menu button at the top left.

Pages refresh themselves every 30 seconds, and new items also arrive
instantly over the live connection. You never need to reload the page.

## 3. Priority, markers and reasons

Every item has a **priority**:

| Pill | Meaning |
|---|---|
| **Critical** (solid red) | Something on *Our stack* is mentioned **and** the item describes an exploited vulnerability or a serious flaw. Act on these. |
| **High** | An article about an exploited vulnerability, a zero-day or a serious flaw with a CVE, or a vulnerability in something you run |
| **Medium** | Vulnerability, CVE, ransomware, breach, malware or phishing language; or something you run is mentioned without warning words |
| **Low** | Everything else |

Two markers can appear before an item's title:

- **Exploited** (red): one of its CVEs is on CISA's Known Exploited
  Vulnerabilities catalog, meaning attacks using it have been confirmed.
- **Affects us** (teal outline): it names something on Our stack, the list of
  what your organisation runs.

Open an item and its panel says **why** it got its priority, for example:
*Why Critical: Exploited: CVE-2026-1234 on CISA's list · Affects us:
FortiGate · Wording: mentions "remote code execution"*. Hovering the
priority pill in a list shows the same reasons.

The full rules are in [how-it-works.md](how-it-works.md#5-analysis-rules).

## 4. Dashboard

The first page after signing in. The **24 h / 7 d / 30 d / 90 d** buttons set
the time range for the banner, the first figure and "Needs attention". All
counts use each item's **published** date (see
[how-it-works.md](how-it-works.md#6-dates-and-counting)).

**The banner** at the top answers "does anything affect us?":

- *Tell OmenWatch what you run* (dashed): Our stack is empty. The button
  opens Settings, Our stack.
- *N items affect our stack* (teal): items in the range mention your kit.
- *N items affect our stack, M exploited* (red): some of them are being
  exploited. The **View** button opens the Affects us page.
- *Nothing in the range mentions our stack*: all clear, with a link to
  exploited items elsewhere if there are any.

**The figures:**

| Figure | What it counts |
|---|---|
| Critical and high | Items with Critical or High priority published in the range (how many are Critical underneath) |
| New since you last looked | Items OmenWatch stored since you last left, minus the ones you've opened |
| Indicators this week | Distinct CVEs, IP addresses, hashes and emails seen in the last 7 days |
| Published this week | Items published in the last 7 days (how many today) |
| Sources | Working feeds out of all feeds; click to see failing ones |

Click a figure to open the matching page.

**Needs attention** lists up to eight Critical and High items from the range,
Critical first. **Source health** lists every feed with its state and, for a
failing feed, the exact reason. **Published per day** is a chart of the last
seven days, stacked by priority.

## 5. Affects us and Exploited

**Affects us** lists every item that mentions something on Our stack,
newest first. **Exploited** lists every item with a CVE on CISA's catalog.
Both use the same list and panel as the Live feed (next section), with a
summary strip on top:

- *Items*: how many are listed (the newest 200 are shown);
- *New since you last looked*;
- *Published in the last 24 hours*;
- *Exploited* (on Affects us) or *Affect our stack* (on Exploited).

**Most mentioned here** shows the Our stack names, CVEs, vendors and actors
that come up most on the page; click one to jump to it. On Affects us,
clicking a stack name filters the page to items that mention it.

If Affects us is empty, check that Our stack has entries (Settings, Our
stack). If Exploited is empty, check Settings, Exploited vulnerabilities:
the catalog may be switched off or unable to download.

## 6. Live feed

Everything OmenWatch has collected, 50 items per page.

**Order:** newest arrivals first. Items that arrived in the same poll of a
feed are listed newest-published first.

**Filters** (combine freely):

- **Search box** on the page: one or more words, matched in any order against the title, summary, source, vendors, actors, indicators and Our stack matches. Every word has to match, so `fortinet exploited` narrows rather than widens.
- **Priority toggles**: Critical, High, Medium, Low. Click to hide or show a level.
- **Affects us** and **Exploited**: show only those items.
- **All sources / All categories**: one feed, or one kind of feed.
- **From / To**: by the date OmenWatch stored the item. The hint next to
  the dates shows the stored range.

**Comfortable / Compact** switches between rows with a one-line summary and
denser rows with titles only. Your choice is remembered and applies to every
list.

**New since you last looked.** Items that arrived after you last left
OmenWatch are grouped under this divider, with a teal dot and a bold title.
**Opening an item marks it read**: the dot goes, the title un-bolds and every
"new" count drops by one straight away, in this tab and any other open tab.
The item stays where it is so the list doesn't jump. **Mark all as read**
clears everything at once.

**The item panel** opens on the right when you click an item:

- priority and category, and **Why** it got that priority;
- for exploited CVEs, a red box with CISA's details: when it was added,
  CISA's deadline for fixing it, and whether ransomware groups use it;
- source, published time and when OmenWatch saw it, vendors and threat actors;
- the summary;
- **Indicators**: every CVE, IP address, hash and email found, each with a
  copy button (**Copy all** copies the lot). Click one to see every item that
  mentions it on the Indicators page;
- **Related**: up to three other items that share its first indicator;
- **Open original** (the publisher's page), **Save** (adds it to Saved), and
  **Mark as unread**.

Close the panel with the ✕ or `Esc`.

## 7. Critical & high, Vulnerabilities, Malware, Ransomware, Saved

These pages work like the Live feed (same list, panel, shortcuts and read
marks), each showing the newest 200 matching items:

| Page | What's on it |
|---|---|
| Critical & high | Items with Critical or High priority |
| Vulnerabilities | Items that mention a CVE, or come from a source in the Vulnerability category |
| Malware | Items that name a threat actor, or come from a source in the Malware category |
| Ransomware | Items that mention ransomware, from any source |
| Saved | Items saved with the star or **Save**. Saves are shared by everyone using this OmenWatch |

Each has a summary strip, **Most mentioned here** chips, and a filter box that
narrows the page by title, source, CVE, vendor, actor or stack name. If a page
says "Showing the newest 200", the Live feed's filters reach everything else.

## 8. Vendors and Threat actors

Chips list the most mentioned vendors (or threat actors) with their counts;
**Find a vendor** narrows the chips. Click a chip to see its items in the
usual list and panel, with a summary: how many items name it, how many are
new, published in the last day, and how many are Critical or High.

Vendors come from a curated list of names; threat actors from a curated list
plus naming patterns such as APT28, UNC3886, FIN7 and TA505. See
[how-it-works.md](how-it-works.md#53-vendors-and-threat-actors-taggingpy).

## 9. Indicators

Every CVE, IP address, hash and email address found in stored items.

**Tabs** (CVEs, IP addresses, Hashes, Emails) show how many distinct values
of each type there are. **Filter** narrows the current tab by text (up to 200
matches are shown).

**The table**, most mentioned first, 25 per page:

| Column | Meaning |
|---|---|
| Mentions | How many items mention it (in the selected day, if one is picked) |
| Sources | How many different feeds mentioned it |
| Highest priority | The highest priority of any item that mentions it |
| First seen / Last seen | When OmenWatch first and last saw it, over all time |

Click a value to open its **drill-down** under the table: every article that
mentions it (with when OmenWatch saw each one) and **Seen alongside**, the
other indicators, vendors and actors that appear in the same articles.

**Exporting.** Tick rows (the box in the header ticks the whole page), then:

- **Copy selected**: one value per line, to the clipboard.
- **Export selected (CSV)**: indicator, type, mentions, sources, highest
  priority, first and last seen (UTC). Values starting with `=`, `+`, `-` or
  `@` are prefixed with `'` so spreadsheets don't run them as formulas.
- **Download blocklist (.txt)** (or *list* for CVEs): one value per line
  under a comment header, ready for a firewall or EDR import.

With nothing ticked, the buttons act on **every** indicator in the current
tab (respecting the selected day and filter).

**The activity calendar** shows, for each day, how many distinct indicators
of the current type OmenWatch saw that day. It's the same count the table
shows when you click that day. Hover a day for "N CVEs in M articles". Click
a day to narrow the table and list that day's articles; **Clear date** goes
back to all time. The arrows move between months.

## 10. IOC database

Indicators of compromise collected on purpose: from **IOC feeds** (lists
published at a URL, set up in Settings), and from your team. Each one keeps
where it came from, how confident its sources are, and when it expires. SIEMs,
firewalls and scripts check values against the same data through the lookup
API ([api.md](api.md#10-lookup-api-for-siems-apiv1)).

It is a different thing from **Indicators** (section 9): those are values
found by pattern matching in article text, which also picks up researchers'
example addresses and hashes of clean files. Nothing moves from one to the
other automatically: a person **promotes** values (below).

**The summary** shows how many indicators are active, how many were added
today, how many expire within 7 days unless a source reports them again, how
many IOC feeds are updating (a failing one is named), and how many values
your SIEMs looked up today, with how many matched.

**Look up values.** Paste up to 1,000 IP addresses, domains, URLs, hashes or
email addresses, one per line, and press **Look up** (or Ctrl+Enter).
Defanged values such as `hxxp://evil[.]example` work. Each value shows
**Match** with its confidence, threat type, malware and sources, or **No
match**, with the reason when there is one (a private address, a value
marked as a false positive, one on the allowlist). Expired indicators only
match with *Include expired indicators* ticked. Click a matched value to open
its details.

**The table**, most recently reported first, 50 per page. The type buttons
(All, IP, Domain, URL, Hash, Email, JA3 / JA4 / cert) show how many active
indicators there are of each; the filters narrow by text, confidence,
malware, source (a feed, *Added by hand* or *Promoted from the news*),
status (Active by default; Expired, False positives, Allowlisted or every
status), and whether your SIEMs looked it up today, in the last 7 or the last
30 days. A red **N×** before a value is how many times your SIEMs looked it
up in the last 7 days: an indicator your network actually touched.

| Column | Meaning |
|---|---|
| Confidence | 0 to 100: the highest any source gives, plus 10 for each further source, at most 100. A number an analyst sets wins |
| Sources | How many sources report it now |
| Last seen | The last time any source reported it |

**Details.** Click a row for its confidence and where the number comes from
("85: highest source 75 (ThreatFox) + 10 × 1 more source"), its threat type,
malware and campaign, first and last report, when it expires, and every
source with its own confidence, reference and anything it said (a port,
whether a URL is still online, the file type). A source that no longer lists
it is shown faded. For a file hash from MalwareBazaar, *Same file* names the
sample's other two hashes; click one to look it up. **Looked up by SIEMs**
says how often your SIEMs asked about it today, in 7 and in 90 days, and when
last. **In the news** says how many stored articles mention it, with the
newest ones; *Show all* opens them on the Indicators tab.

**Changing indicators** needs the Settings password, because SIEMs and
firewalls act on what's here:

- **Edit**: confidence (empty uses the sources' number), threat type,
  malware, campaign, tags and a note. Feeds never overwrite what you type;
  they only fill fields that are empty.
- **Mark as false positive**: lookups and exports stop returning it, and no
  feed can bring it back. **Not a false positive** undoes it.
- **Delete**: removes it. A feed that still lists it adds it again, so to keep
  a value out for good, mark it as a false positive instead.

**Promoting from the news.** On the **Indicators** tab, tick IP addresses,
hashes or emails (or open one) and press **Promote to IOC database**; in any
article's detail panel, **Promote indicators** takes that article's IP
addresses, hashes and emails, with the article as the reference. Both open
the same form as *Add indicators*, with a warning to check each value
first and a confidence of 50, and the values get their own source,
*Promoted from the news*. CVEs aren't indicators of compromise, so they
can't be promoted.

**+ Add indicators**: paste values one per line, or **Import a CSV or text
file** (for a CSV, name the column holding the values, or leave it empty and
OmenWatch picks it). Set the type (or let OmenWatch detect it), confidence,
threat type, malware, campaign, lifetime, a reference and a note; they apply
to every value. The result says how many were new, how many were already
stored, and which values were refused and why.

**How values are stored.** Each value is stored once, in one spelling:
lowercase domains and hashes, international domain names as punycode,
defanged text restored, `ip:port` stored as the IP (the port is kept with
the source). Private, loopback, link-local, multicast and other non-public
addresses are refused, so your own networks can't become indicators. A
32-character hash is taken to be MD5 and a 40- or 64-character one SHA-1 or
SHA-256; for JA3 or certificate fingerprints, which look the same, choose
the type.

**Expiry.** An indicator expires when no source has reported it for its
lifetime, counted from the last report: IP addresses 30 days; domains, URLs
and email senders 90 days; JA3, JA4 and certificates 180 days; hashes never.
A feed or a manual entry can set its own lifetime. An expired indicator that
a source reports again becomes active again. Expired indicators are never
returned to SIEMs; they stay under the Expired filter and are deleted 90 days
after they expire, or after the time chosen in Settings, IOC feeds, *Keep
expired indicators for* (30 days to 2 years, or forever).

## 11. Analytics

Trends over **7 d, 30 d, 90 d or 12 months**, all by published date:

- **Summary**: items published (with the change from the previous period of the
  same length), Critical and high, distinct indicators found, and how many
  sources published anything.
- **Published per day**, stacked by priority. Hover a bar for that day's numbers.
- **Priority mix**, with the change from the previous period.
- **Top sources**: items, how many were Critical or High, and share of all
  items.
- **When items are published**: weekday by hour, in the server's time zone.
  Darker cells mean more items.
- **Most mentioned vendors** and **threat actors**.
- **Categories**, by the category of each item's source.
- **Indicators found**: distinct values of each type.

## 12. Search

The search box in the header:

- a **CVE**, **IP address**, **hash** or **email address** opens that
  indicator's drill-down on the Indicators page;
- anything else searches the Live feed.

Press `/` from anywhere to jump to it.

## 13. Sources (administrators)

Sources are the RSS and Atom feeds OmenWatch reads. OmenWatch starts with
none.

**The health strip** at the top: *Healthy* (of all sources), *Failing* (and
the oldest failure), *Waiting or paused*, and *Items today*.

**The table** lists failing feeds first. For each source:

| Column | Meaning |
|---|---|
| Status | **Healthy** (last check worked), **Failing** (last check failed), **Waiting** (not checked yet), **Paused** |
| Source | Name, category, how often it's checked, items stored; for a failing feed, the reason ("HTTP 404 Not Found", "URL returned a web page, not an RSS/Atom feed", "no response from the server within 15 s"…) and when it started failing |
| Last success | When the feed last worked |
| Today | Items stored from it today |
| Response | How long the last check took |

**Actions** on each row: **Test** (checks the feed now without changing
anything), **Edit**, **Pause/Resume**, **Remove** (also removes its stored
items).

**Adding or editing a source** (the **+ Add source** button):

- **Name**, **RSS/Atom URL**, **Category** (General, Government,
  Vulnerability, News, Malware, Research), **Icon URL** (leave empty to
  use the site's own icon) and **Poll interval** in seconds.
- **Test feed** checks the address without saving: "Valid RSS 2.0 feed:
  Example, 16 items, newest published 2 hours ago. 4 of them mention a
  CVE", or exactly why it doesn't work.
- Saving runs the same test. If it fails, the button changes to **Save
  anyway**, so a broken feed is only saved on purpose (for example, one
  that's temporarily down).

**Also on this page:** **Refresh all now** (checks every enabled source
immediately), **Export** / **Import** (the source list as JSON, for another
OmenWatch; the file contains feed addresses, which can include API keys, so
treat it as confidential), and **Lock** (locks Settings and Sources again
until the Settings password is entered).

The category matters: it decides what shows on the Vulnerabilities and
Malware pages, and the Categories chart in Analytics.

## 14. Settings (administrators)

Settings shows one section at a time; the menu on the left switches between
them and your last choice is remembered.

**Collection**

- *Default check interval for new sources*: pre-filled in the Add source
  form.
- *Deep extraction* (on by default): fetch each new article's full page, not
  just the feed's summary, before rating it and extracting indicators. Real
  indicators are rarely in the summary. It costs one extra request per new
  article.

**Our stack**: the vendors, products and systems you run. Add a **name** and,
optionally, other spellings under **Also match** (separated by commas). Items
whose title or summary mention one are marked **Affects us** and rise one
priority level. Matching is by whole words, ignoring case, except short
all-capital names such as *APC* or *NAS*, which must match exactly. The table
shows how many stored items each entry marks; every stored item is checked
again when the list changes. **Vendors named in your items** suggests names
from your feeds. Good entries: firewalls, switches and routers, hypervisors,
storage, VPN and remote access, identity, UPS and cooling management, and
the software on top.

Each entry can also hold the **Version we run** (several, separated by
commas) and the date it was **Last updated**. Both are optional. They're
shown in the detail panel of the items the entry marks, to help you judge
whether an advisory applies; they never change an item's priority.

**Exploited vulnerabilities**: CISA's Known Exploited Vulnerabilities
catalog. The switch turns it on or off; the status line shows how many
vulnerabilities are in it and when it was last updated (or why the last
update failed); **Update now** downloads it immediately. **Catalog address**
can point at an internal copy of the same JSON file on a server without
internet access; leave it empty for CISA's official feed.

**IOC feeds**: lists of indicators published at a URL that fill the IOC
database. **+ Add IOC feed** asks for:

- *Start from* (new feeds only): pick a known public feed and the form is
  filled in for you. Test it, then add it; every field can still be changed.
  Besides the built-in readers below, it offers these lists:

  | List | Gives you |
  |---|---|
  | C2IntelFeeds: C2 IPs / C2 domains | Command-and-control servers seen in the last 30 days (a few hundred) |
  | ThreatView: Cobalt Strike C2 | Cobalt Strike team servers, about 1,200 |
  | OpenPhish (free feed) | Recent phishing URLs, about 300 |
  | Emerging Threats: compromised IPs | About 600 hosts seen as compromised |
  | ThreatView: high-confidence IPs | About 14,000 malicious IPs |
  | IPsum, level 3 | IPs on at least 3 public blocklists, about 18,000 |
  | Botvrij.eu: SHA-256 | Hashes from Botvrij.eu's public reports |

  Under **Use with care**: CINS Army and blocklist.de (mostly scanners and
  brute force: context, rarely a sign of compromise) and Tor exit nodes (not
  malicious; shows traffic that came through Tor). They get a low confidence
  so they don't drown out the C2 lists. Check each publisher's terms before
  relying on its data.

- *Format*: one of the **built-in readers**, which fill in everything else,
  or any plain text or CSV list (below). The built-in readers:

  | Reader | Gives you | Key |
  |---|---|---|
  | ThreatFox (abuse.ch) | IPs with ports, domains, URLs and hashes from the last 48 hours, with malware family, threat type and ThreatFox's own confidence for each | abuse.ch's free Auth-Key, if they ask for it |
  | URLhaus (abuse.ch) | Malware download URLs from the last 30 days, with tags and whether each is still online | as above |
  | MalwareBazaar (abuse.ch) | SHA-256, MD5 and SHA-1 of recent malware samples, each its own indicator, with the malware family | as above |
  | Feodo Tracker (abuse.ch) | The current botnet C2 blocklist, with ports (a snapshot list) | not needed today |
  | SSLBL (abuse.ch) | SHA-1 fingerprints of certificates used by malware C2 (a snapshot list) | not needed today |
  | AbuseIPDB blacklist | IPs reported for abuse, with AbuseIPDB's confidence score for each (a snapshot list) | a free AbuseIPDB key, required; fetched at most every 5 hours (the free plan allows 5 downloads a day) |

  Picking one fills in its name, address, key header, interval, threat type
  and whether it's a snapshot; you can still change them, for example to
  point at an internal mirror. ThreatFox and AbuseIPDB give each value its
  own confidence; the feed's confidence is only used when a value has none.

- *Name* and *List URL* (http or https; an internal mirror works the same way).
- *Format*: plain text, one value per line (blank lines and lines starting
  with `#` are skipped; only the first word of a line is read), or CSV. For a
  CSV, *Test feed* lists the columns and picks the one holding the values;
  you can change it, and add a malware column and a date column.
- *Indicator type*: detected for each value, or fixed when the list holds
  only one kind, which also refuses anything that doesn't fit.
- *Confidence*, *Threat type* and *Lifetime*: given to every value from the
  feed, since plain lists carry no context.
- *Fetch every*: 15 minutes to 24 hours. OmenWatch asks the server whether
  the list changed and skips it if not.
- *Snapshot*: for lists of the current bad set, such as a C2 blocklist. A
  value that drops off the list stops counting for this feed at the next
  download; if another source still reports it, it stays active on that
  evidence. Leave it off for lists that only add.
- *Key header* and *Key*: for lists that need a key (abuse.ch's free
  `Auth-Key`, for example). The key is stored on the server and never shown
  again.
- *Size limit*: 30 MB unless you raise it, up to 500 MB.

**Test feed** downloads the list and reads it without saving anything:
how many lines, how many of each type, how many comment lines were skipped
and which values were refused and why. The feeds table shows each feed's
health the way Sources does, with what the last download brought (new
values, values that dropped off a snapshot list, refused values). **Update
now** downloads one straight away; the other buttons edit, pause and remove
it. Removing a feed expires the indicators only it reported. *Keep expired
indicators for* (90 days by default; 30 days, 6 months, 1 or 2 years, or
forever) decides how long expired indicators stay before they are deleted.
OmenWatch ships with no IOC feeds. Check each feed's terms before relying on it.

**Allowlist**: values the IOC database must never hold. Add an IP address, a
range such as `198.51.100.0/24`, a domain (which also covers its subdomains,
and URLs and email addresses on them) or any exact value, with a reason.
Matching values from feeds are dropped on arrival, and stored ones stop
being returned by lookups and exports straight away. Removing an entry
brings them back.

**Alerts**

- *Desktop notifications* and *Notify me for*: see [Alerts](#15-alerts-desktop-notifications-and-webhooks).
- *Webhooks*: see the same section.

**Storage**

- *Currently stored*: the date range and number of items on disk.
- *Keep items for*: forever (the default), 2 years, 1 year, 6 months, 90 days
  or 30 days. Older items are removed about once an hour.
- *Reprocess all*: re-rates every stored item, re-extracts tags and
  indicators, and re-checks Our stack and the catalog with the current rules,
  without re-reading the feeds. With deep extraction on, it fetches article
  pages again. Worth doing after an upgrade that improves detection.

**Backup and restore**

- *Download backup*: the whole database (items, sources, settings, webhooks,
  sign-ins) as one SQLite file.
  The IOC database is a separate file (`ioc.db`) and isn't in this backup.
- *Download IOC backup*: a copy of the IOC database (indicators, their
  sources, false-positive marks, the allowlist, and the IOC feeds with their
  keys). Restoring it is done on the server; see the
  [administration guide](administration.md#9-data-backups-and-retention).
- *Restore from file*: replaces **everything** with a backup. A safety copy
  of the current database is kept on the server first (the three newest are
  kept).
- *Export sources*: the source list as JSON.

**Appearance**: light theme on or off (also the moon button in the header).

**Security**

- *Team password*: set, change or remove it. Changing or removing it signs
  out everyone who signed in with it, including wall screens.
- *Signed-in devices*: every browser that's signed in, with how it signed in,
  whether it's remembered, when it was last active and from which address.
  **Sign out** ends one; **Sign out all other devices** ends all but yours.
- *API keys*: see [Using the API](#17-using-the-api).
- *SIEM keys*: keys for SIEMs, firewalls and scripts that check values
  against the IOC database. A SIEM key can call the lookup API (`/api/v1`)
  and nothing else; it can't read the dashboard or change settings. Create
  one per system, so each can be revoked alone.
- Reminders for resetting the Settings password and enabling HTTPS.

## 15. Alerts: desktop notifications and webhooks

**Desktop notifications** are your browser's own pop-ups. Turn them on in
Settings, Alerts, allow them when the browser asks, and choose the lowest
priority that should trigger one (Critical only; Critical and high; Critical,
high and medium; Everything). They only appear while a OmenWatch tab is open.
Browsers only allow notifications on **HTTPS** (or on the server itself), so
on plain HTTP Settings shows the permission as *blocked (insecure
connection)*; run `sudo omenwatch-admin setup-https` on the server.

**Webhooks** send a message to another system (a team chat channel, a
ticketing system, your own script) whenever a new item matches, with no
browser needed. In Settings, Alerts, **+ Add webhook**:

- **Name** and **Webhook URL** (receives an HTTP POST with a JSON body).
- **Keyword filter**: comma-separated; any one appearing in the title or
  summary matches. Empty means any item.
- **Source filter**: one source, or any.
- **Minimum priority**: any, Medium and above, High and critical, or
  Critical only.
- **Only items that affect our stack** and **Only exploited vulnerabilities
  (CISA KEV)**.
- **Allow self-signed certificates**: for an internal HTTPS endpoint with its
  own certificate. It turns off certificate checking for this webhook only.
- **Protect this webhook with a key**: the key is then needed to see the real
  URL or change the webhook. There is no way to recover a lost key: delete
  the webhook and create it again.

All filters that are set must match. The **test** button sends a sample
message immediately. The message looks like this (a `text` line that most
chat tools display as-is, plus the structured data):

```json
{
  "text": "[CRITICAL] Example advisories: Remote code execution in a VPN gateway (Affects us: VPN gateway; Exploited: CVE-2026-1234)",
  "omenwatch": {
    "id": "…", "title": "…", "link": "https://…", "summary": "…",
    "severity": "critical", "source_id": "…", "source_name": "Example advisories",
    "category": "vulnerability", "vendors": [], "actors": [],
    "cves": ["CVE-2026-1234"], "watch_hits": ["VPN gateway"], "kev_cves": ["CVE-2026-1234"],
    "matched_webhook": {"name": "SOC channel", "keyword": null, "min_severity": "high",
                        "only_affects_us": false, "only_exploited": false}
  }
}
```

`severity` carries the priority (critical, high, medium or low).

## 16. Setting up a wall screen

1. On the screen's browser, open OmenWatch and sign in with the **team
   password**, ticking **Remember this device**. It stays signed in for 90
   days since it was last used, through restarts and upgrades.
2. Leave it on the **Dashboard** (or Affects us). Everything refreshes by
   itself.
3. Use the dark theme (the default) for a room display.
4. Watch the header: **Not updating** in red means no data has arrived for
   two minutes. Check the network and the service before trusting the
   screen again.

If the team password changes, or someone signs the screen out in Settings,
Security, it shows the sign-in page again.

## 17. Using the API

Scripts and other dashboards read OmenWatch's data with an **API key**:

1. Settings, Security, **API keys**: type what will use it (for example
   *SIEM export*) and **Create key**.
2. Copy the key immediately. OmenWatch keeps only a fingerprint and can't show it
   again.
3. Send it with every request:

```bash
curl -H "Authorization: Bearer pmk_…" "https://omenwatch.example/api/items?severity=critical,high&limit=20"
```

A key can read everything but change nothing. Revoke it from the same
list. The endpoints are described in [api.md](api.md).

SIEMs and firewalls that check values against the IOC database use a **SIEM
key** instead (Settings, Security, **SIEM keys**), with the lookup API:

```bash
curl -H "Authorization: Bearer pms_…" "https://omenwatch.example/api/v1/lookup?value=203.0.113.45"
curl -H "Authorization: Bearer pms_…" "https://omenwatch.example/api/v1/export?type=ip&min_confidence=70&format=txt"
```

A SIEM key works only there, and an API key doesn't work there. See
[api.md](api.md#10-lookup-api-for-siems-apiv1).

## 18. Keyboard shortcuts

| Key | Where | What it does |
|---|---|---|
| `/` | anywhere | Jump to the search box |
| `J` / `K` | any item list | Next / previous item (opens it in the panel) |
| `O` | any item list | Open the selected item's original page |
| `S` | any item list | Save or unsave the selected item |
| `Esc` | any item list | Close the item panel |

Shortcuts are ignored while you're typing in a field.

## 19. Questions and problems

**Why is an item High when nothing we run is involved?** It describes a
zero-day or a serious flaw with a CVE, or it's about a CVE on CISA's list.
Open it and read **Why**. Ransomware, malware and breach stories on their
own are Medium.

**Why is an item Critical?** It mentions something on Our stack *and* has an
exploited CVE or serious-flaw wording. If the stack match is wrong (a
product name that's also an ordinary word, say), refine the entry in
Settings, Our stack.

**An item says "Wording rated high" instead of the words it matched.** It was
stored before OmenWatch recorded that detail. An administrator can run
Settings, Storage, Reprocess all.

**The "new" counts look wrong.** They're kept per browser: another computer
has its own. Mark all as read resets them.

**A feed says Failing.** The reason is on the Sources page. Common ones:
*HTTP 404* (the address changed), *URL returned a web page* (not a feed
address), *could not resolve the host name* or *no response* (network or DNS
from the server).

**Desktop notifications never appear.** They need HTTPS and an open
OmenWatch tab. See [Alerts](#15-alerts-desktop-notifications-and-webhooks).

**The page asks me to sign in again.** Your session ended or was signed
out. Sign in again; tick Remember this device on your own computer.
