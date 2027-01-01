<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/logo-dark.png">
  <img src="docs/brand/logo.png" alt="" width="440">
</picture>

# LifecycleGuard

**LifecycleGuard is a self-hosted, open source web application that lists the software installed on your Linux servers, and tells which versions are end
of life (EOL) or affected by known vulnerabilities (CVEs).** It connects over SSH, without an agent, and compares everything on your own machine: your
inventory is not sent to anyone, except what you choose to send with your own webhooks.

![From the home page to a CVE that attackers use, the servers that have it, and one of these servers](docs/images/tour.gif)

- **What it answers**: which server runs this software? In which version? Until when is it supported? Which CVEs affect it, and which one comes first?
- **For**: system administrators and security teams who run Debian, Ubuntu, Red Hat Enterprise Linux, Rocky Linux or AlmaLinux servers, with packages,
  Docker images and software installed by hand.
- **Its rule**: a failure is *unknown*. It is never displayed as "absent", "0 CVE" or "up to date".
- **Data**: endoflife.date, the Debian security tracker, OSV, the NVD and EPSS.
- **Built with**: Python, Django and PostgreSQL, deployed with Docker Compose. Apache-2.0 license.

> **Version 1.0.0**. The interface is in English, French or Spanish, light or dark.

| | |
|---|---|
| ![Home page](docs/images/home.png) **Home**: what is at its end of life, and what comes next | ![Software of a server](docs/images/server.png) **A server**: each software, its support and its CVEs |
| ![Urgent CVEs](docs/images/cves-urgent.png) **CVEs**: the ones that attackers use come first | ![Notifications](docs/images/notifications.png) **Notifications**: to a chat, a ticket tool or your own service |
| ![Calendar in the dark theme](docs/images/calendar.png) **Calendar** of the ends of life, in the dark theme | ![Calendar in the light theme](docs/images/calendar-light.png) The same page, in the light theme |

These 50 servers do not exist: start the same [demonstration](demo/README.md) on your machine. **Every feature, with its role and its limits: [Features](docs/features.md).**

## Contents

[Installation](#installation) · [First start](#first-start) · [Features](#features) · [Known limits](#known-limits) · [Architecture](#architecture) ·
[Dependencies](#dependencies) · [Network flows](#network-flows) · [Guides](#guides) · [Development](#development) · [Origin](#origin) ·
[Acknowledgements and sources](#acknowledgements-and-sources)

## Installation

You need a Linux machine with 2 processors, 4 GB of memory, 10 GB of free disk, Git, `openssl`, Docker with Compose 2.24 or later, and free ports 80
and 443.

```sh
git clone https://github.com/valentintraen/LifecycleGuard.git lifecycleguard && cd lifecycleguard
deploy/configure.sh localhost          # on this machine only: another name needs a certificate, see the guide
docker compose up -d --build --wait proxy
docker compose exec web python manage.py createsuperuser
```

Then log in at <https://localhost/>. The browser shows a warning: on `localhost`, the certificate comes from a local authority.

**Before you connect it to real servers**, open only the [network flows](#network-flows) that are necessary, and give it an SSH account of its own that can only read the versions
of the components, never `root`: see [the recommendations](docs/installation.md#recommended-open-and-allow-only-what-is-needed) and the [SSH guide](docs/ssh-account.md).

For a real server and its certificate, follow the [installation guide](docs/installation.md). Later, `deploy/update.sh` backs up,
installs a new version, checks it, and returns to the former one after a failure: see [Update](docs/update.md).

It only installs versions signed with the key of the project, whose fingerprint is:

```
SHA256:kyiBNOLCVf3QZdFMwvXkwzPlY6YyHbt/mMXOB8m6OS8
```

## First start

Nothing is collected or downloaded before you ask for it. In the **Administration** area:

1. **Keep a copy of `ENCRYPTION_KEY`**, from `.env`, away from the backups. Without it, the stored secrets must be entered again.
2. **SSH profiles**: add the account that reads your servers. The [SSH guide](docs/ssh-account.md) says how to create it, without `root`.
3. **Servers**: add one, or paste a list. Test the connection, approve the host key if a password is used, then collect.
4. **Schedules**: enable the collections and the imports. Everything is disabled at first.
5. **NVD data**: confirm the first download, about 265 MB. Once it is finished, enable the updates of the NVD in **Schedules**: without them, the new CVEs
   are never found.
6. **End of life** and **CVE products**: decide about what is displayed as **To decide**. Before that, it is not checked, or not completely.
7. **Tags** and **Users**: create the accounts, and choose the tags of each one. Without a tag, a viewer or a manager sees no server.
8. **Webhooks**: optional, to be told by a chat or a ticket tool.
9. **Backups**: from the application, or `deploy/backup.sh` every night. See [Backup and restore](docs/backup.md).

## Features

**Inventory**
- Servers with an address, a port, an SSH profile, notes and colored tags. They are added one by one or from a pasted list, and can be suspended, or decommissioned when they no longer run.
- Tags given by a person, or by a regular expression on the name of the server.
- SSH with a key or a password. A host key that changes always blocks the connection until an admin approves it.
- Collection on demand or on a schedule, for all the servers or for some tags.

**Discovery of what is installed**
- LifecycleGuard can find by itself what runs on a server, beyond its catalog: active services with their packages and ports, and the images of the containers. An admin chooses the servers and starts it.
- It lists the software that no component watches yet, with its servers and versions. Each one is declared in a few clicks, with a trial, or ignored.
- It reads neither a command line, an environment variable nor the content of a file, and says what it could not read. A program installed by hand that is not a service is only seen by its open ports.

**Software catalog**
- **128 components are supplied**, ready to be detected: for example `nginx`, `postgresql_server`, `openssl`, `docker` and `nodejs`. 74 products of endoflife.date are
  added to them, except those that a component already finds.
- Your own components, from the interface or a private file, with four types of detectors: package, command with a regular expression, Docker image, and
  HTTP request made on the server itself.
- Trial of a component on a server before it is saved: versions, end of life, products of its CVEs, and the raw answer when no version is read.
- Several versions of the same software on a server. A component can be ignored when another one is present.

**End of life**
- State of each version: supported, ending within 6 months, end of life, or unknown, with its date and its source.
- A package that certainly comes from Debian, Ubuntu `main` or Fedora follows the support of its system. The date that counts can be chosen: standard, main or extended support.
- Last version published in each cycle, and the cycles that are still supported.
- Dates entered by hand for a software that endoflife.date does not know.

**Vulnerabilities**
- Packages of the distributions: comparison with the data of the distribution, which knows the fixes that it ported.
- Other software: comparison with the NVD and with what the author of each CVE published.
- Priority from P1 to P4, from EPSS and CVSS. A CVE known to be exploited is always P1, and has its own mark.
- What an update fixes, what has no fix, and what is still to review are counted apart. A CVE has its fixed version when it is known.
- A CVE can be marked as not concerned, with a mandatory reason. The mark ends when the version changes, and is questioned when
  the result changes, when the CVE is known to be exploited, or when it becomes P1.
- Code of another software inside a component can be declared: its CVEs are then to review.

**Dashboards**
- Home page with what to look at first, then: software by end of life, software of a server, places of a software, CVEs, calendar of the end-of-life dates, history,
  last changes, and APT pins.
- Filters by tag, software, version, priority and severity. Every chart has its numbers in text.

**Notifications**
- Contact points that accept JSON or plain text over HTTPS: chat, ticket tool, your own service. A site that only reads the fields of a form cannot be used.
- Ready messages: software installed, removed or updated, new CVEs, end of life in less than a chosen number of days, servers no longer collected, decisions
  that wait, data that is too old, and backups that failed.
- For each one: threshold, tags, grouping by software or by CVE, frequency, title and text. The same one can be used several times, such as P1 at once
  and P2 every day.

**Administration and security**
- Three roles: a viewer reads, a manager collects and marks CVEs, an admin configures. Viewers and managers only see the servers of their tags, everywhere.
- Each list of the dashboards in a spreadsheet or in CSV, with its filters and the age of its data.
- Audit log of every change, without any secret, that an admin can download. Its retention can be limited. Secrets are encrypted, and never displayed again.
- Personal data: export of an account, and names of the deleted accounts replaced with a number. See [Personal data](docs/privacy.md).
- State of the system: collections, imports, worker, queue, last backup, and the new versions, if you allow this check.
- Address for a supervision tool: worker, imports, age of the data and scheduled backups, in one code.
- Backups on demand or on a schedule, in a folder of the machine, with the command that restores each one. Never a download.
- HTTP API to read the servers and their CVEs, to search by CVE or by software, and to start a collection, with tokens limited by role, tags and date. See [API](docs/api.md).

## Known limits

- The libraries inside a software are not detected. Declare them, or their CVEs are not found.
- A CVE is found by the names of its product. It can be missed when it is published under a name that nobody chose, when its
  package has a name that no detector gives, or, for a component that you add, only as an operating system or a device. Check the products chosen for your components. The others are in the
  [known defects](docs/known-defects.md).
- Packages are read on Debian, Ubuntu, Red Hat Enterprise Linux and their derivatives. The CVEs of the packages are compared for Debian, Red Hat Enterprise
  Linux, Rocky Linux and AlmaLinux. **For the packages of Ubuntu, they are displayed as not checked.**
- For Red Hat Enterprise Linux, Rocky Linux and AlmaLinux, the public data only has the CVEs that an update fixes, and some are missing, above all for
  Rocky Linux. The packages of modules are not checked. The CVEs without a fix are known for Debian only.
  Nothing proves that a package comes from these distributions: except the kernel, it follows the dates of its project, and is *unknown* after their end.
- The automatic public certificate was not tried with a real public domain.
- It reports, and changes nothing on your servers: it installs no update.
- It is not a network scanner, nor a full inventory of the packages: it only follows the components of its catalog. The discovery sees neither a library nor a
  package without a service.
- Every server is reached directly over SSH, without a jump host. Windows servers are not supported.
- Accounts are local: there is no single sign-on yet.
- Public data has mistakes. What cannot be decided is displayed as *to review*, and an answer never replaces the advisory of the publisher.

## Architecture

```text
Browser, API ── HTTPS ──▶ proxy (Caddy) ──▶ web (Django) ──┐
                                             │             ├──▶ db (PostgreSQL: data and job queue)
Public data ◀── HTTPS ── worker (Django) ────│─────────────┘
Webhooks    ◀── HTTPS ──┘  │                 │
                           └── SSH ──▶ servers ◀── SSH ── (tests and trials)
```

| Service | Role |
|---|---|
| `proxy` | The only published one. HTTPS, certificate, headers |
| `web` | Pages and API. Opens an SSH connection only to test a server or to try a component |
| `worker` | Collections, imports, comparisons, schedules and webhooks |
| `migrate` | Prepares the database and loads the catalog at each start, then stops |
| `db` | Reachable by the application only |

`web`, `worker` and `migrate` are the same image, without `root` and without access to Docker. Details and reasons: [Architecture](docs/architecture.md).

## Dependencies

| | |
|---|---|
| On the machine | Linux, Git, `openssl`, Docker Engine, Compose 2.24 or later |
| Images | `python:3.12-slim`, `postgres:17.12-alpine`, `caddy:2.11.9-alpine`, and `uv` for the build. The client of PostgreSQL 17 of Debian, for the backups |
| Python | Django 5.2 LTS, Gunicorn, Paramiko, cryptography, psycopg, WhiteNoise, XlsxWriter. Exact versions in `uv.lock` |
| On the monitored servers | An SSH account, and no agent. `curl` for the HTTP detectors. For the images, the right to use `docker`: the method of the guide installs a script that lists them, allowed by `sudo` |

No script comes from another site, and no external service is needed to display a page.

## Network flows

"Machine" is the one that runs LifecycleGuard.

| From | To | Port | Purpose | Needed |
|---|---|---|---|---|
| Browsers, API clients | Machine | TCP 443 | Interface and API | Yes |
| Browsers, certificate authority | Machine | TCP 80 | Redirection to HTTPS, validation of the public certificate | With `CERTIFICATE=automatic` |
| Machine | Your DNS server | UDP and TCP 53 | Names of the sites below, and of the servers declared by their name. For a webhook to a private address, also `host.docker.internal` and `gateway.docker.internal`, that only Docker Desktop knows | Yes |
| Machine | Monitored servers | TCP 22, or the port of each server | SSH: tests and collections | Yes |
| Machine | `endoflife.date` | TCP 443 | End-of-life dates | Yes, for the end of life |
| Machine | `security-tracker.debian.org` | TCP 443 | CVEs of the Debian packages | For Debian servers |
| Machine | `osv-vulnerabilities.storage.googleapis.com` | TCP 443 | CVEs of the Red Hat, Rocky Linux and AlmaLinux packages | For these servers |
| Machine | `nvd.nist.gov` | TCP 443 | CVEs of the other software | Yes, for these CVEs |
| Machine | `epss.empiricalsecurity.com` | TCP 443 | Probability of exploitation | Recommended: without it, only the CVEs known to be exploited are P1 |
| Machine | `api.github.com` | TCP 443 | New versions of LifecycleGuard | Optional, disabled at first |
| Machine | Sites of your webhooks | TCP 443, or the port of the address | Notifications: they name the software, the versions, the CVEs and the servers, as you write them | Optional |
| Machine | `acme-v02.api.letsencrypt.org`, or `acme.zerossl.com` and `api.zerossl.com` if the first one fails | TCP 443 | Public certificate | With `CERTIFICATE=automatic` |
| Machine | `docker.io` and `docker.com` (Docker Hub), `ghcr.io` and `githubusercontent.com`, `pypi.org` and `files.pythonhosted.org`, with their subdomains | TCP 443 | Build of the images | Installation and updates only |
| Machine | `deb.debian.org` | TCP 80 | Client of PostgreSQL, during the build. Its packages are signed | Installation and updates only |
| Machine | `github.com` | TCP 443 | Code and signed versions | Installation and updates only |

The worker can use an outbound HTTP proxy, set in **Internet access**: the machine then needs the address and the port of this proxy instead of the public
data, GitHub and the webhooks. The requests for public data say nothing about your servers or your software: complete
files are downloaded, then compared here. The HTTP detectors run on the monitored server itself: they need no other opening.

The browser of a person only contacts another site after a click on a link: `nvd.nist.gov` or `www.cve.org` on the page of a CVE, and, for an end-of-life
date entered by hand, the address that a person of your team gave as its source.

### For the CI and the development only

**The machine that runs LifecycleGuard needs none of these.** "Workstation" is the one of a developer; the CI is the one of GitHub, or your own runner. All use TCP 443, and both also need
the sites that build the images, above.

| From | To | Purpose |
|---|---|---|
| CI, workstation | `grype.anchore.io` | Database of the CVEs that Grype searches in the images. The images are read on the spot, and never sent |
| CI, workstation | `docker.io` and `docker.com`, `ghcr.io` and `githubusercontent.com`, with their subdomains | Images of Grype and gitleaks. gitleaks contacts nobody |
| CI, workstation | `deb.debian.org`, TCP 80 | Client of PostgreSQL, for the image of the application |
| CI, workstation | `pypi.org`, `files.pythonhosted.org` | Python packages, and their known CVEs for `pip-audit`, which sends the names and versions of these public packages |
| CI, workstation | `github.com`, `api.github.com`, `githubusercontent.com` with its subdomains, `releases.astral.sh` | Code, actions, `uv` and the Python that it installs |
| CI, workstation | `cdn.playwright.dev`, or `playwright.download.prss.microsoft.com` if it fails | Chromium, for the tests in a browser |
| CI, workstation | The package servers of the system | Libraries of Chromium, with `--with-deps` |

The tests themselves contact nobody.

## Guides

- [Features](docs/features.md): each page, how to use it, the role that it needs and its limits
- [Demonstration](demo/README.md): 50 fictional servers, to try everything without a server
- [Installation](docs/installation.md): a real server, the certificate, the first steps
- [Update](docs/update.md): new versions, return to the former one, key of the project
- [Backup and restore](docs/backup.md)
- [Personal data](docs/privacy.md): what is kept, for how long, and what is left to you
- [SSH account](docs/ssh-account.md): the account to create on your servers, and what it can do
- [API](docs/api.md): for the applications that read the servers and their CVEs
- [Your own components](private/README.md): the format of the catalog
- [Requirements](docs/requirements.md), [architecture](docs/architecture.md), [known defects](docs/known-defects.md) and [roadmap](docs/roadmap.md)

## Development

Requires [uv](https://docs.astral.sh/uv/). Docker is not needed: without `DB_HOST`, a local
PostgreSQL server is started in `.devdb/`.

```sh
uv sync
uv run python manage.py migrate
uv run python manage.py load_catalog
uv run python manage.py createsuperuser
uv run python manage.py runserver     # http://localhost:8000/
uv run python manage.py run_worker    # in another terminal: runs the collections
uv run pytest
uv run playwright install chromium   # once. Add --with-deps when system libraries are missing
uv run pytest tests/browser
uv run ruff check . && uv run ruff format .
```

`deploy/smoke-test.sh` checks the running Compose stack of the current folder, on the ports that this
stack publishes, with `SITE_HOST=localhost`. It needs `curl`, and briefly stops the database.

### Before pushing

A Git hook blocks a push that would publish an internal name or a private IP address, in a file, a
file name, a commit or tag message, the name or e-mail address of an author, committer or tagger, or a
branch name. It needs Python 3 and is activated once per clone:

```sh
touch private/forbidden-terms.txt      # then add one term per line; Git ignores this file
git config core.hooksPath .githooks
```

- Upper and lower case are equivalent, and a term is also found inside a longer word. Lines starting
  with `#` are comments. Without this file, every push is blocked.
- Every commit to push is read. If a term is found, rewrite the commit: removing it in a new one would
  still publish the old one.
- Your own name and e-mail address are checked like the rest, without exception: do not list a term
  contained in your public name or in your GitHub `noreply` address. To correct the identity of the
  last commit, set `user.name` and `user.email`, then run `git commit --amend --reset-author`.
- What is already published and compressed files are not checked.
- `git push --no-verify` skips the hook. Nothing replaces it on the server: the terms stay private.

### Contribute

[How to contribute](CONTRIBUTING.md), [report a vulnerability in private](SECURITY.md), [what changes in each version](CHANGELOG.md).

## Origin

LifecycleGuard was created with [Claude Code](https://claude.com/claude-code), from a real project in service that was coded by hand. That project gave the
needs and the experience of daily use. The code of this repository is new.

## Acknowledgements and sources

Thank you to the people who publish what LifecycleGuard needs. **None of them endorses, certifies or sponsors it.**

- **End of life**: [endoflife.date](https://endoflife.date), under the MIT license.
- **CVEs**: the [NVD](https://nvd.nist.gov), with the descriptions of the [CVE Program](https://www.cve.org) and the
  [CVEs known to be exploited](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of the CISA; the
  [Debian security tracker](https://security-tracker.debian.org); the advisories of Red Hat (CC BY 4.0), Rocky Linux and AlmaLinux, published by [OSV](https://osv.dev).
- **Scores**: the [EPSS Special Interest Group of the FIRST](https://www.first.org/epss/). The scores are generated by Empirical Security.
- **Software**: Python, Django, PostgreSQL, Caddy, Paramiko, uv, and those that they use. Tests and checks: pytest, Playwright, ruff, pip-audit, gitleaks and Grype.

This product uses data from the NVD but is not endorsed or certified by the NVD.

The role, the link and the license of each one, with the notices that they ask for: [THIRD_PARTY.md](THIRD_PARTY.md).

## License

[Apache-2.0](LICENSE)
