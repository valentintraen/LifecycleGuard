# LifecycleGuard: architecture

## 1. Overview

A Django monolith, a PostgreSQL database, a background worker and an HTTPS proxy.

```
Browser ── HTTPS ── proxy (Caddy) ── web (Django) ──┐
                                                    ├── PostgreSQL (data + job queue)
   Public data, webhooks ──────────────── worker ───┘
                                            └── SSH ── monitored servers
```

Every address that the worker contacts is in the table of the [network flows](../README.md#network-flows).

`web` and `worker` share the same code and image. `web` only opens an SSH connection when a user
tests a server or tries a component.

| Choice | Reason |
|---|---|
| Django 5.2 LTS | Built-in accounts, forms and migrations; supported until April 2028 |
| Server-rendered pages, no JavaScript | The product is mostly tables and forms; one language to maintain |
| PostgreSQL | Partial unique constraints, and a job queue without Redis |
| Paramiko | SSH in Python, with the host key checked before authentication |
| Fernet (`cryptography`) | Authenticated encryption with key rotation |
| XlsxWriter | Spreadsheets written row by row, so a long list does not fill the memory. It only writes, and has no dependency |
| WhiteNoise | Serves the style sheet from the application; Django does not do it in production |
| Caddy | Automatic certificates, short configuration |
| Docker Compose | One-command deployment |
| pytest, Playwright, ruff, uv, GitHub Actions | Tests, linting, locked dependencies, continuous integration |

Rejected: FastAPI with React (two projects to maintain), Grafana (business rules scattered in SQL),
Celery with Redis (an extra service that this scale does not need).

## 2. Modules

| Application | Responsibility | Depends on |
|---|---|---|
| `config` | Settings, encryption of the secrets, security headers, menus, languages, files to download, health page | `accounts`, `audit` |
| `accounts` | Users, roles, access control, servers that each one can see (`accounts/scope.py`) | `inventory`, `dashboards` |
| `audit` | Audit log, its file and its retention, shared pages to create, edit and delete an object (`audit/pages.py`) | `config`, `accounts` |
| `inventory` | Servers, tags, SSH profiles, SSH connection, check of the stored secrets | `config`, `config_store`, `accounts`, `audit` |
| `catalog` | Components, detectors, trial runs, catalog loading, rules of the APT pins | `accounts`, `audit`, `inventory` |
| `jobs` | Queue, worker, schedules | `accounts`, `audit`, `inventory` |
| `collect` | Detector execution, what a trial would keep, installation history, APT pins, pages that show, create and edit a server | `accounts`, `audit`, `inventory`, `catalog`, `jobs`, `lifecycle`, `matching`, `nvd`, `scores`, `vulns`, `exemptions` |
| `discovery` | Software of the servers that no component watches: reading, suggestions | `accounts`, `audit`, `catalog`, `collect`, `inventory`, `jobs` |
| `config_store` | Settings editable in the interface: outbound proxy. HTTPS client | `config`, `accounts`, `audit` |
| `vulns` | Vulnerability databases, comparison, findings | `accounts`, `config_store`, `jobs` |
| `nvd` | Files of the NVD: import, updates | `accounts`, `audit`, `config_store`, `jobs` |
| `scores` | EPSS scores, priority of a CVE | `accounts`, `config_store`, `jobs`, `nvd` |
| `matching` | Products of the NVD chosen for the components, comparison, results | `accounts`, `audit`, `catalog`, `inventory`, `jobs`, `lifecycle`, `nvd`, `scores`, `vulns` |
| `exemptions` | CVEs marked as not concerned | `accounts`, `audit`, `catalog`, `inventory`, `jobs`, `matching`, `scores`, `vulns` |
| `dashboards` | State of the whole fleet, home page, dashboards, their charts and their files | `accounts`, `audit`, `catalog`, `collect`, `config`, `exemptions`, `inventory`, `jobs`, `lifecycle`, `matching`, `nvd`, `scores`, `vulns` |
| `notify` | Webhooks: contact points, notifications, messages and their sending | `config`, `config_store`, `accounts`, `audit`, `catalog`, `collect`, `dashboards`, `inventory`, `jobs`, `lifecycle`, `matching`, `nvd`, `scores`, `vulns`, `system` |
| `system` | State of the application itself: collections, imports, worker, version. Backups in the folder of the machine. Check of the published versions | `config_store`, `accounts`, `audit`, `dashboards`, `inventory`, `jobs`, `lifecycle`, `nvd`, `scores`, `vulns` |
| `lifecycle` | EOL products and cycles, import, matching, state | `accounts`, `audit`, `catalog`, `config_store`, `jobs` |
| `api` | HTTP API for applications, and its tokens | `accounts`, `audit`, `catalog`, `collect`, `dashboards`, `exemptions`, `inventory`, `jobs`, `lifecycle`, `matching`, `nvd`, `scores`, `system` |
| `privacy` | Expired sessions, export of the data of an account, names of the deleted accounts | `accounts`, `api`, `audit`, `exemptions`, `inventory`, `jobs`, `lifecycle` |

`config` also names every application in its settings and URLs, which is not counted here.

Business rules (EOL state, priority, version comparison) are pure Python functions, tested on
their own. Views contain none of them.

## 3. Data model

- **Server**: unique name, address, port, profile, tags, approved host key, pending host key, OS, release, last contact, last connection test and its result, date and author of its decommissioning.
- **SSHProfile**: user, authentication type, encrypted secrets, use of `sudo` for Docker.
- **LoadedName**: entry of a catalog file already loaded or left out.
- **Component**: unique name, active flag, "ignored if present" → Component, product and CVE names given by the catalog, code of other software that it contains.
- **Detector**: component, type, target, regular expression, command run in the container.
- **Installation**: server, component, version, full version, origin (type of the detector), name of
  the package or image, source package and its version, provider of the package and its repository, first seen, last seen, ended. Partial unique constraint: one open installation per server, component, origin
  and full version.
- **PinReading**, **Pin**: what the last collection knows about the APT pins of a server, and the pins.
- **Suggestion**, **Sighting** (`discovery`): software seen by a discovery, ignored or not, with the component declared from it, and the servers where it is, with its version, services and ports.
  **SourceReading**: what the last discovery knows about the services, the ports and the images of a server.
- **Job**: type, optional server, author (a person or an application), status, dates, message, unknown detections.
  Partial unique constraint: one queued or running job per type and server.
- **Heartbeat**: last time a worker was alive.
- **User**: name, role, language, tags of the servers that they see.
- **Tag**: name, color, and an optional expression on the name of the servers. **ServerTag**: a tag of a server, given by a person, by its name, or by both.
- **Schedule**: job type, enabled, frequency, time and time zone, next run, and the tags that limit the collections.
- **State**, **File** (`nvd`): progress of the complete import, date until which every change is known, last import of each file.
- **Vulnerability** (`nvd`): CVE, status, dates, description or reason of the rejection, and the products, versions and scores as published.
- **Name**, **Listing**, **Index** (`matching`): vendors and products named by the CVEs, which CVE names which one, and a
  number that grows with each change.
- **Decision**, **Choice**, **Refusal** (`matching`): products of a component, each one automatic or chosen by a person, with the
  reason, those that a person left out, with the versions installed at that time, and what waits for a decision.
- **CheckedVersion**, **Result** (`matching`): version of a component, what it was compared with, and its CVEs with the
  verdict. **Failure**: component stopped by an error, number of attempts and date of the next one. A result is closed with its reason, never deleted. Partial unique constraint: one open result per version and CVE.
- **Exemption** (`exemptions`): CVE marked as not concerned: component, source, package, origin, version, reason, author and their tags, date, result
  known at the decision and whether the CVE was P1, installations displayed at that time, and how it was closed. Never deleted, except with its component: entries of the audit log then keep the version, the reason, the dates and the end of each one, for ever as the others. Partial unique constraint:
  one active mark per version, source and CVE.
- **Product**, **Cycle**: endoflife.date data, with the date they were last confirmed. **Import**: last success.
- **ProductMatch**: product of a component, or none, automatic or chosen by a person, and the date that counts.
  Suggestions are computed.
- **ManualDate**: version entered by a person: start, end of life, source, author and day.
- **Retention** (`audit`): days that the entries of the audit log are kept, or no limit, and last check by the worker. A single row.
- **DeletedAccount** (`privacy`): number of a deleted account that was made anonymous, and the date. Never its name.
- **OutboundProxy**: address, username, encrypted password. A single row.
- **Contact**, **Delivery**: a site with its encrypted address and secrets, and the format of its messages; each message, its state and its tries.
- **Notification**, **Known**, **Watch**: what a contact point is told, and when; what each notification already told; the last time when the worker looked for
  something new.
- **Backup**, **BackupSettings**: each known backup, with its result and its version, never its content. The days without one before a warning, the folder and the number to keep.
- **Updates**: the versions found by the last check. The address is in the code.
- **LinkAddress**: the address of the application in the links of the messages.
- **Source**, **Advisories**: last import of each vulnerability database, and what it says about a package of a release.
- **CheckedPackage**: a version of a package of a release, seen on one or more servers, and the import it was compared with.
- **Finding**: CVE of a checked package, kind, fixed version, opened, closed. One open row per CVE and version.
- **Epss**, **EpssFile** (`scores`): probability and percentile of each CVE, and the last import.
- **Token** (`api`): application, role, last day, tags, hash and first characters of the token, last use, revocation.
- **AuditEntry**: author, action, object, details without secrets.

The EOL state and the priority are computed, never typed in. If they are stored for performance,
a single function writes them.

## 4. Key mechanisms

### Accounts and access
- Each view declares the role it requires. A middleware refuses any view that declares none.
- The password check locks the account row, so simultaneous attempts cannot exceed five failures.
  Attempts made during a lock do not extend it. Every refusal shows the same message.
- Changes to accounts go through one module, which protects the last active admin and emits a
  signal. `audit` listens to it and writes its entry in the same transaction.
- The log keeps a copy of names, so entries outlive the users they mention. A login attempt with an
  unknown username is not recorded there: the value may be a password typed in the wrong field.
- **Rights by tag** (`accounts/scope.py`, the only place where they are decided): the tags of the account or of the token are read at each request, in `AccessMiddleware`
  or in the `endpoint` of the API, and kept in a context variable for this request. The default manager of every table with a server (`Server`, `Installation`,
  `PinReading`, `Pin`, `Job`, `Sighting`, `SourceReading`) and of `Tag` adds the condition to each query, when it runs: a page has nothing to do, and cannot forget it.
  - **Closed by default**: a request starts without any visible server, and the web server sees none outside a request either (`close_by_default`, in `config/wsgi.py`): a
    thread or a file sent after the page. The worker and the commands see everything.
  - What reads more is named: `scope.everything()`, the table `ServerTag`, the joins from a component. A test lists the files that use them, and fails
    for a new one. Another one checks that every table with a server has this manager.
  - A page is not even called when no server is visible: the middleware answers with a page that says it.
  - The tests open every page of a manager and every address of the API with hidden servers, in lists, numbers and filters, and by the address of a hidden object.
  - **Limit**: the day when a CVE was first found is the one of the version, on any server.
- Sessions last 12 hours, and end when the account is disabled or its password reset.

### Scores and priority
`scores/rules.py` computes the priority each time it is displayed: it is never stored, so a score that arrives late counts at once.

- **CVSS** comes from the files of the NVD, also for the packages of a distribution. The highest one of the versions 3 and 4 that the NVD
  itself gives counts first, then that of the author of the CVE (CVE-11). A score of the version 2 never comes before another one, whoever gives it: it only counts
  alone, and the pages, the files (*Version of CVSS*) and the API (`cvss_version`) say it. CVSS is only used for a CVE that EPSS does not know.
- **EPSS** is a daily file, complete and the same for everybody. Nothing about the servers is sent. The published address
  always answers with a redirect, which is never followed: the worker asks for the file of the day by its name, then for those of the
  two days before. The message of the job gives the date of the file, and why a more recent one was not used:
  a status 403 or 404 means that it *is not available yet*, with the status between brackets. When none of the three can be downloaded, or when the scores of the site are more than 7 days old, the import has failed.
- **Old scores**: a warning after 7 days. After 30 days, EPSS can only raise the priority that CVSS gives: it never says that a CVE is low.
- A file that is not understood, older, or that lost more than 10% of its scores is refused, and the former one is kept.
- The CVEs of a list are in the order of the priorities. **Not scored** is between P3 and P4: nothing says that it is low.
- A CVSS score that could not be read is counted in *not scored*. The lists and the page of confirmation tell why.
- **Known to be exploited**: P1, whatever EPSS and CVSS say. The date comes from the files of the NVD (list of the CISA). A CVE that is
  missing there is *not known*, and keeps the priority of its scores. The date is read apart: an unreadable score does not hide it, and a CVE that was
  known to be exploited stays so when its description becomes unreadable. The page of the CVEs of a version tells which ones are not known, and a warning
  says when the NVD is not completely imported, or more than one day old. In P1, the exploited ones come first.
- Without any import of EPSS, only the CVEs known to be exploited can be P1. The pages of a server and of its CVEs say it. They also say when the scores
  are more than 7 days old, and when the NVD is not completely imported or is more than one day old.
- The numbers by priority contain neither the marked CVEs, nor those that the distribution considers unimportant.
- **Unimportant, but known to be exploited** (`exemptions.rules.is_minor`): the CVE is open, counted, P1 and told like any other, with the opinion of the distribution beside it.
  Its result is the one that the distribution gives apart from this opinion: fixed by an update, without a fix, or undetermined. Without knowing if attackers use it, because the
  NVD does not have it, it stays unimportant, the list of the CVEs gives the number of these, and the CVEs of the version are *not complete*, on the pages, in the files and in the API.
- **What Debian ignores or postpones** (`nodsa`, *ignored*, *postponed*, *end-of-life*) stays open: it only says that no advisory is planned. A CVE that the NVD disputes stays too. A CVE that the
  NVD rejected is only removed from the comparisons with the NVD: the distribution keeps its own answer.
- **Marks**: `was_urgent` keeps whether the CVE was P1 at the decision. For a mark made before the scores existed, it was not known: a CVE that is
  P1 now puts it in question, unless it was already known to be exploited.
- A CVE known to be exploited keeps its own alert. A mark made when it was already known stays, also when EPSS rises later, or when the mark is older than
  this rule: the person knew what matters most, that attackers use it.
- A notification already told every CVE known to be exploited, at its highest level: the change of priority tells nothing twice.

### Dashboards
`dashboards/fleet.py` evaluates the whole fleet, or a part of it, each time a page is displayed. The totals and the lists read the
same object, so they cannot be different. Nothing is stored: an import or a decision counts at once.

- **Speed**: the installations with the same values are read as one group, and evaluated once. The CVEs of a server are only merged when its
  page is displayed: the home page counts them. With 1,000 servers and 10 different kernels compared with the NVD (about 21,000 CVEs each, 211,000 results in
  total), each page takes 2.5 seconds at most on a development machine, measured one page at a time with the data of the demonstration for the version 1.0.0: about 2.1 for the lists of CVEs, 1.9 for the home page.
  With 4 different servers in the place of 50, it was 1.8 at most.
- **Scores**: PostgreSQL itself copies the CVSS scores and the date of the first attack out of the JSON of each CVE, in two generated columns
  (`nvd.Vulnerability`). They cannot differ from it, and a page never opens the JSON of thousands of CVEs.
- **CVEs of a version**: each list has pages of 100, and its title gives the total. The CVEs known to be exploited are named above the
  lists, and come first in their priority. The affected versions and the fix are only computed for the CVEs of the displayed page.
- **Garbage collector** (`config/wsgi.py`): it runs less often, because a page can create 200,000 objects at once.
- **State of a server**: the worst of its versions, in the order *end of life*, *ending soon*, *unknown*, *supported*. A server without
  any version, or never collected, is *unknown*. The unknown versions are always counted apart.
- **Late**: no successful collection for more than 3 days, or never. A server that answers but whose collection fails is late too. A
  suspended server is not, but the age of what is displayed about it is told on the pages of the software.
- **Decommissioned** (INV-10): `inventory.models.in_service` is the only rule. `Fleet()` leaves these servers out, and `Fleet(keys)` reads exactly the
  servers that are given, so the page of a decommissioned one still answers. A list gets its keys from `dashboards.services.selection`: those in service, or
  only the decommissioned ones, never both. The lists say how many servers they leave out, and the page of a CVE where it still is.
  Their installations and marks stay open, their versions are still compared, and `notify.watch` keeps what it told about them: nothing is told as
  fixed, and nothing is told twice after a return. `ssh_target` refuses them, whatever the caller. `tests/test_decommissioned.py` counts
  the queries of each file: a new one fails until it was reviewed for this rule.
- **Version**: one line for each component, version and answer about its end of life. A package of a distribution follows its
  system, so the same version can have several lines.
- **Not determined**: a component that the last successful collection could not determine makes its server *unknown*, unless something
  worse is known, or it is set aside (COL-9 below). It is displayed on the page of the component too.
- **CVEs**: each one is counted once, without the marked ones and those that a distribution considers unimportant, unless they are known to be exploited. The versions that are
  not checked, or not completely, are always counted beside them: `rules.doubts` gives every reason. "No open CVE" is only
  displayed without any of them, and the marked and unimportant ones are told apart.
- **Last 24 hours**: what the collections and the comparisons saw for the first time. A first collection lists everything it found.
- `inventory` cannot import the dashboards: `inventory/search.py` has two functions that `dashboards` replaces when the
  application starts, for the state column and the filters of the list of the servers.

### Charts and dashboards by category
`dashboards/charts.py` computes the geometry, `templates/charts/` draws it in SVG: no JavaScript, no library, nothing that the content policy refuses.
- Positions are in percent: a chart follows the width of its panel. A part that exists is at least 1% wide, and its real number is written.
- `tone` is the name of a color: the state of a version, the level of a priority, the band of a severity. `static/style.css` has one value of each for
  each theme: red (act), amber (soon), blue (information), green (good), gray (not known). They were checked for the common color blindnesses.
  The palest blue is too light alone: its name and its number are always beside it.
- A chart is hidden from the screen readers: its legend, its table or its list of numbers says the same. Each line of a timeline is described.
- In a timeline, the year is under the first month of each year that is displayed, or under every month for more than two years.
- `dashboards/boards.py` reads the data of the dashboards from `Fleet`, like every other page. A version that ended is evaluated today, on the
  present system of its server, and has no CVEs.
- **Last of its cycle?** `lifecycle.state.is_last` compares the installed version with the last published one. An installed version that is less precise,
  or more recent than the data, is *unknown*. A package of a distribution is not compared: the distribution corrects its own version. For a package whose provider is not certain, *no* becomes *unknown*, as *yes* does
  when the data is more than 30 days old. A component that only borrows the dates of a product (`xtrabackup` and `mysql`) is not compared: neither its name,
  nor its packages, nor its images are the ones of the product.

### Lists in a file (DSH-15)
- `dashboards/tables.py` selects what a list contains, for its page and for its file: they cannot be different. `dashboards/export.py` declares the columns.
- **Compared in part with the NVD** (`Summary.is_compared`): when nothing was found for its own products but a year of the NVD, a product to decide or the code of another software is missing, the version is *not complete*, and not *not checked*.
  `is_checked` stays false: it is never "0 CVE", and the API still answers `null`.
- **What is not known** is a word: "Unknown", "Not checked", "Not known". A number of CVEs is never 0 when some can be missing, and the next columns say
  if it is complete, and why. A component that is no longer searched for is not complete either. The CVEs marked as not concerned and the unimportant ones have
  their own columns.
- **Around the rows**: date, filters, also those that apply when nobody chose one (6 months for the calendar), age of each public data, warnings of the page, and a sentence when the account only sees a part of the servers. In the
  second sheet of the XLSX, and above the header in the CSV.
- **A filter that is not valid is refused**: ignored, it would give more than what was asked for.
- **A page says which filter it does not know** (`config/filters.py`, DSH-17). What it knows is read from its context: the fields of the forms that received the address, the names of its
  lists, and `other_filters` for what a view reads by itself. A new page that forgets it displays the warning, and `tests/test_filters.py` follows every link to find that. Only simple words are repeated, so that a link cannot write a text on the page.
  A value that is not valid is told at the top too, by the title of its field. A form names in `shows_nothing` the fields that display nothing when they are wrong: the list is then not wider.
- **One export at a time** for each account: it uses a process of the application until its end.
- **Written before it is sent**, in a temporary file that the system deletes with the request: an error gives no file, rather than a part of the list. The rows are read
  by groups of 1,000. Measured with 1,000 fictional servers and 40,000 installations: 13 seconds in CSV, 17 in XLSX, without more memory.
- **Texts**: in XLSX, everything except a number is written as a text, so that a spreadsheet calculates and follows nothing. In CSV, see the apostrophes
  of the [audit log](#audit-log-in-a-file-and-its-retention-sec-10). A text that is too long for a cell is replaced with a sentence, and a list with too many rows
  for a spreadsheet is refused: nothing is cut in silence.
- The file is in the language of the person, and its dates are in UTC, as `2026-12-28`.

### Sorting by column (DSH-18)
- **One way for every list** (`config/sorting.py`): `?sort=name`, or `?sort=-name` for the other direction. A list declares its columns, in `dashboards/columns.py` or `inventory/search.py`: a title, a key and the reason why it can be not known.
  The tag `sort_header` writes the title with its link, and `pages/sorted.html` the sentences above the list. No script.
- **A key that gives `None` is not known**: `Sorting.apply` places these lines first, in both directions, and counts them for the page and the file. Two lines with the same value keep the usual order.
- **CVEs**: by the number of P1, then of P2, P3, not scored and P4. A zero is only a zero when everything was checked, nothing is counted apart, and a server that has it was collected in the last 3 days. In the same way, a server that is *supported* and was not collected since is not known.
  A date of end of life is the one of the version: the age of the collection does not change it. A number that is a minimum stays in its place, and its line says so, as before.
  What is no longer installed cannot be sorted by CVEs: they are not counted.
- **Versions**: `matching.versions.order`, which also gives the usual order of the lists. It is only for a person: it never decides if a version is affected. `-preview.7`, `-SNAPSHOT`, `-M1` or `rc1-alpine` come before the final version. A text such as `r57` or `jdk-17` has no known order, and comes first.
- **On the whole list, before the pages.** For the servers and the places, only the keys are read, then the rows of the page (`Ordered`). Measured with 1,000 fictional servers, 40,000 installations and 640 versions: at most 0.1 s more, except the servers
  by end of life (0.3 s instead of 0.1) and the places (1.1 s instead of 0.7, and 1.5 by CVEs).
  What is no longer installed is never deleted: with 160,000 of them, 0.5 s in the usual order, 2.3 s at most when sorted, and 330 MB. `boards.former_states` reads each different answer once.
- **A column that does not exist** is not applied, and the page says it without repeating it. The file is refused, like a wrong filter. The API has no sorting.
- **Small screens**: the titles are usually hidden there. Those of these lists stay, as a line of links.

### APT pins
`catalog/pins.py`, after the components in each collection. One command reads `/etc/apt/preferences` and `/etc/apt/preferences.d`, without `sudo`.
- `PinReading` tells *read*, *no APT* (from `/etc/os-release`) and *unknown*. Without it, the pins were never read. `Pin` is replaced by each success, and
  kept by a failure. When no collection succeeded for 3 days, the pins are displayed with their date, as they may have changed.
- A file that cannot be read, or that is not understood, makes the whole reading unknown: a missing pin must not look like no pin. The files
  that APT ignores because of their name are ignored too.
- A pin is compared with the installed packages only when it names a version (`Pin: version …`). With a negative priority, this version is forbidden.
  The comparison is the one of APT: without the epoch of the installed version, a pin has no effect. Regular expressions are displayed, not compared.
- The priority of the pins between them is not computed: the page shows each pin that concerns the package.

### CVEs of the fleet
- **List**: one line for each open CVE, with the filters in the address. The numbers of the home page open it, and come from the
  same function. The severity is the band of the CVSS score that decides the priority; without any score it is *unknown*, never
  *none*.
- **Version filter**: `8.4` selects 8.4 and 8.4.21, never 8.40, and `=8.4` only itself. The versions of the chosen component are suggested. The versions not
  checked are then only those selected, but every server that is late or not determined is still counted. Without any version, nothing was
  compared, and the page says so. The suggestions follow the component after "Filter": the pages have no JavaScript.
- **Page of a CVE**: what to do for each version (`rules.action`), every server concerned, the marked ones too, then where nothing is
  known: the versions of the same components with a doubt, those of a database that does not publish the CVEs without a fix, the servers where the last collection could not determine them, and the
  number of versions not checked, of late and of suspended servers. A CVE without any result never means that no server is concerned.
- **What a server was not asked** (`services.missing`): a server collected before the last change of the detection of a component did not look for it. The home page, the lists, their files, the page of
  a CVE and those of a server tell the number of these servers, for the chosen component or for the whole catalog, or that the chosen component is inactive, and never leave "0" or "nothing matches" alone. A server that was never read has
  *unknown* in the place of a number. It lasts until the next collection. The API says the same with `outdated_servers` and `is_outdated`.
- **Why "0 CVE" is not an answer** (`Entry.reasons`): what the comparison does not know (`Entry.doubts`), an unimportant CVE that is perhaps exploited, and an inactive component, whose version
  is perhaps another one. The notifications only read `doubts`: the others do not prevent a CVE from being fixed, and told again when it comes back.
- **Limits of the list**: `services.gaps` tells everything that can hide a CVE. "No open CVE" is only displayed without any gap.
- **Fix**: its version is only given when a published range contains the installed version with certainty. Otherwise it is "not
  determined", never "unknown to everybody". A server that got a marked version later is *not verified* on the page too.
- **Public page** (CVE-14): the address only contains an identifier with the format of a CVE, checked by the route.
- **Calendar**: the dates of a period, on a timeline. The versions already at end of life, with a later date, or without a known one, are counted beside it.
- **Speed**: the open CVEs are only read by the pages that display them. `Entry.found` is `None` until then, so a page that
  forgets to read them fails instead of displaying that nothing was found.

### Menus
`config/navigation.py` gives its panel to every page: the dashboards, or, in the administration area, its own entries and a link back. A page belongs to the entry whose prefix starts
its internal name: `tag_edit` is in "Tags". A test refuses a page that has no place.

- The role comes from the view itself: the menu repeats no permission, and hiding a link is never the protection.
- The menu of the account is a `<details>` element: the browser opens it, with the keyboard too, without JavaScript. It stays open
  until its name is pressed again. On a phone, it pushes the page down instead of covering it.
- The pages of the servers and of their CVEs belong to "All servers". Those that add, change or delete them, and the host keys, are in the administration area. Each dashboard has its own entry.
- On a small screen, a box opens the panel, with the keyboard too.

### Tags
- The row between a server and a tag says who gave it: a person, the name of the server, or both (`by_person`, `by_name`). An expression only
  changes `by_name`. Without any reason left, the row is deleted. Everything that uses a tag reads the same table, whatever the reason.
- **Expressions are evaluated by PostgreSQL**, as a parameter and never as SQL text (`services.named`). Python cannot stop a regular expression that takes
  hours; PostgreSQL does it after one second, and most of these expressions are not slow there. References (`\1`) are refused.
- Evaluated when a tag is saved, for every server, and when a server is saved, for it alone. One lock for both (`_lock_tags`), taken before the lock
  of any row: a server and a tag saved together always see each other.
- An expression that fails later refuses the server that is saved, with the name of the tag: a server without its tag would be missing in a limited collection.
- A tag changes the servers that a scheduled collection or a notification concerns: the preview says which ones. A server that gets a tag is new for the notifications that this tag
  limits: what is already known about it is told, whoever gave the tag.
- The color comes from a list, as a class: no text of a person becomes a style. None is the red, amber or green of the states, and the label is
  square where a state is round.

### Secrets
- `ENCRYPTION_KEY` holds one or more Fernet keys, separated by commas. The first one encrypts, all of
  them decrypt: a new key can be added in front without losing the existing secrets.
- A secret is never sent back to the browser, even when its form contains an error. An empty field
  keeps the stored secret; a new private key also replaces the passphrase.
- The audit log only records that a secret was set.

### Audit log in a file, and its retention (SEC-10)
- **The file** is sent while it is read, so its size does not matter. It is asked for with a form, not a link, since it writes an entry: the days, the
  format and the number of entries. It has the texts of the database, in English. JSON has the exact values.
- **Formulas**: in CSV, an apostrophe precedes `=`, `+`, `-` and `@` at the start of a value, and after a line break, a tabulation or a semicolon, and after a quote there: a
  spreadsheet that expects semicolons cuts there, even inside a value between quotes (`config/files.py`). A negative number or a list written with
  hyphens has the apostrophe too: a tool that needs the exact values reads the JSON.
- **Retention**: a single row, without limit at first: an update deletes nothing. 90 days at least, in the form, the code and the table. When entries
  would be deleted, their number and the limit are displayed, then sent back with the form: if the number changed, the page comes again. The limit is a
  whole day in UTC, so that this does not happen at each second.
- **Deletion**: by the worker, once a day, and just after a change of the setting. Its entry, with the number and the limit, is in the same transaction.
- **Kept for ever**: the entries whose action has the words "as not concerned", and the marks, which are in another table. A test reads the code of
  `exemptions`: an entry about a mark without these words makes it fail.

### Personal data (SEC-11)
The list of the data and of its durations is in [privacy.md](privacy.md).

- **A name is copied**, so that an action stays readable without its account: audit log, marks, tokens, dates, decommissioned servers. `privacy/services.py` names each copy. A test
  reads every model: a new field whose name looks like the one of a person makes it fail until it is added there. A name inside a text is not seen by this test: the application only
  writes one in the end of a mark and in the entry of a deleted tag, which are both replaced.
- **Which rows belong to a deleted account**: the link to the account is empty, or there is none in this table. When an account has the same name today, only
  the rows before its creation. An account that exists is never touched.
- **Anonymous**: the five tables are locked during the replacement, so that nobody adds a copy meanwhile. If somebody is writing for more than half a second,
  nothing is changed and the admin tries again. The number of rows is confirmed: if it changed, the page comes again.
  The name is sent in a form, never in an address, which stays in logs. The entry in the audit log has the number, not the name.
- **Number**: a key of `DeletedAccount`. It has spaces, which a username cannot have: it is never taken for an account.
- **Sessions**: the worker deletes the expired ones at each round. **Logs of the containers**: 5 files of 10 MB each, set in `compose.yaml`.

### SSH connection
1. On first contact, with a private key, the host key is accepted and logged: the private key itself
   is never sent, so another machine could not reuse it. With a password, the connection stops before
   authentication.
2. An admin compares the fingerprints and approves them, one by one or for several servers at once.
   A key accepted automatically does not count if the server later uses a password.
3. A different fingerprint blocks the connection until it is approved again.
4. The approval names the fingerprint the admin compared: it is refused if the server has presented
   another key since. Changing the address or port revokes it.
5. A server can be tested before it is saved. The key it presented and its approval are kept in the
   user's session, never in the form, and saved with the server if its address and port are the same.
6. Once logged in, the test runs `true` to check that the account can run commands.

A test lasts 25 seconds at most, plus the time to resolve the host name. Its result is dropped if
the server was modified meanwhile. Only a full success updates the date of the last contact.

### Detection

| Type | Method | Absent when |
|---|---|---|
| Package | A single `dpkg-query` or `rpm` per server, chosen from `/etc/os-release` and filtered in Python | No package matches |
| Command | Run with a time limit, regular expression applied in Python | The program or the file is not on the server, or what the condition of `if …; fi` looks for is missing |
| Docker | Running containers: tag (only a version at its start: `php8.3-apache` is the one of PHP), then label, then a command in the container | No `docker` command for the account (checked without `sudo`; with `sudo`, the script must say it too), or no container, even stopped, has a matching image |
| HTTP | `curl` run on the server | Never |

Anything else is *unknown*, because a failure says nothing about the software:

- any type: timeout, permission denied, unreadable version;
- command: any other exit status, even without output. A test such as `[ … ] && echo` ends with 1 when
  it is false: write `if [ … ]; then echo …; fi` to report *absent*;
- command that says "not found": an installed program says it too, about its interpreter, another program or a file of its settings. A second command
  (`commands.exists_command`) asks if the program and the files given to it exist, so that `java -jar /opt/tool/tool.jar` is not only about `java`: a link whose
  target was removed and a file that cannot be run count. So do their folders, up to a common one such as `/usr/local/bin` or `/opt`: the software was perhaps only moved.
  The list of the common folders is `_SHARED_FOLDER`: those of the system, of systemd, and of the languages (`/usr/lib/jvm`, `site-packages`). One that is missing there gives
  *unknown*, never *absent*. A folder that the account cannot open, or a link to a disk that is not mounted, is a doubt too. It is only asked about a single program, followed by usual options, full paths and words such as `version`. With
  `;`, `|`, `&&`, `>`, another `PATH`, a module (`-m`), code (`-c`, `-e`, `-r`), an option with a value that is not a path or any other word (`php artisan`), nobody knows what is missing;
- command that succeeds without any output: its errors can have been thrown away (`2>/dev/null | head -1`). Three forms can say *absent*: `rpm -qa …`;
  `if command -v TOOL; then …; fi` or `if [ -e FILE ]; then …; fi` (also `-f`, `-r`, `-s`, `-x`), when the tool or the file is missing for the question above: the
  condition is false for a broken link too; and `. /etc/os-release && if [ "$ID" = debian ]; then …; fi`, with one or several values of `ID` and `NAME`. Any other condition, `else`, `elif` or a
  command before the `if` is unknown (`commands.condition_command`);
- Docker: a stopped container of the image, since its software and its CVEs come back when it starts, and any failure of Docker. The stopped ones are listed apart
  (`docker ps -aq`): when only this list fails, the versions that run are kept, with everything else unknown. With `sudo`, the script gives both, or nothing. One that is stopped with the
  same image as another that runs changes nothing: its name and its identifier are compared, since `latest` can have another one. An image without a container is not searched;
- HTTP: everything without a version, whatever the status, and a refused connection: a service that is stopped, or whose page changed, is still
  installed. A 5xx is unknown even with a version. Redirects are not followed; a version found in the response of a redirect is accepted. **Consequences**: a component with an HTTP
  detector is *not determined* on every server that does not have it, and its installation is never closed by a collection: an admin closes it by hand.
  When it is found for the first time, nobody is told: it was perhaps already there;
- an expression that takes more than 2 seconds. `re` cannot be stopped, and stops the other threads: it runs in another process
  (`catalog/expressions.py`), which receives no secret and is killed.

- Commands are stopped after 15 seconds by `timeout`, on the server itself, and their output is limited.
- Container identifiers go from one `docker` command to the next in variables of the server's shell:
  the application never puts a collected value in a command.
- `sudo` is used for Docker only if the SSH profile says so. A command detector includes its own.
- With `sudo`, the account can only run `deploy/lifecycleguard-containers`, a fixed script without any argument (SEC-4): a right on `docker inspect --format *` gave the environment
  variables of every container. The script gives Docker an empty environment and prints five fields, in JSON when they come from an image, between two known lines. The
  application refuses any other form. Without the script, everything is *unknown*, on a server without Docker too: only the script can tell it, with an account that sees no `docker` either.
- Every trial of detectors is recorded in the audit log, since it can run a command never saved. Nothing else is written.
- **A trial says what a collection would keep** (`collect/trial.py`): the versions, their end of life and the products of their CVEs, with the rules of
  the collection and of the automatic choices, on objects that are never saved. What a person already chose for this component counts. When no version is read,
  the page shows the first 1,000 characters that the server answered to a command, an HTTP request or a list of images.
  `catalog` does not know `collect`: it calls the function that `collect` registers in `catalog.services.PREVIEWS`.
  **Limits**: the CVEs themselves are not compared, the products of the code that it contains are not named, and a component hidden by another one is
  shown as if it was not. The system that a package of the distribution follows comes from the past collections: on a server that was never collected, its
  end of life is unknown.

An installation is closed only when **all** detectors of the component reached a conclusion. One exception: another version was found in the same way
(package, command, image, HTTP) and every detector of this type answered. The former version was then replaced, whatever another detector does not know.
Results are saved in one transaction per server, after the SSH connection is closed.

- If the connection fails, even halfway, the collection fails and no installation changes.
- A server has one active collection at a time. "Save and collect" never adds a second one: a queued collection reads
  the server when it starts, so it uses the new values. One that is running keeps the former address and profile: its
  result is dropped at the end, and a person collects again. The page says it.
- The same form sent twice creates one server and one collection: the second answer opens the server that exists, if its
  name, address, port and profile are the same.
- "Ignored if present" has one level only: a component that hides another cannot be hidden itself. If
  the other component is *unknown*, what was found is kept, with its CVEs, and the page of the server says that it is not determined. The start is then unsure: nobody is
  told of the installation, but its CVEs are notified. When the other one was known on this server, both are then
  displayed: it was perhaps replaced. If it is found again, the period of this one ends.
- What could not be determined is kept with the job and displayed on the server page.
- **Closed by hand** (`collect/closing.py`): only an admin, only an open installation that the last successful collection could not determine, checked under the lock
  that a collection takes to save. The reason is in the installation (`closing_reason`), the author in the audit log. The component stays *not
  determined* on this server. A collection that finds it creates a new period, as for any software that comes back. The end is unsure: nobody is told.
- **Set aside** (COL-9, `collect/rules.py`): `Detection.cause` names the only three failures that suggest nothing: `refused`, `curl` and `mute`. Any other one, present or future,
  is a clue. For a silent command, `presence_command` asks the server if one of the programs, files or folders that it looks for exists. Without a clear answer, there is a clue. It never
  gives *absent*.
  - It only reads **simple forms**: programs or files with their options, joined by `|`, `||`, `&&` or `;`, then `head`, `tail`, `cut`, `sort`, `tr` or `grep` as filters, and `LANG` or
    `LC_…`. A variable, a loop, a condition, `cd`, `$(…)`, or anything else is a clue: nobody knows what such a command looks for. Two reviews found broken
    programs that a more complete reading did not see: **do not extend these forms**. To be *absent* elsewhere, write `if [ -e /opt/tool ]; then …; fi`.
  - The decision is taken when a collection is saved, and written in `Job.unknown` (`aside`). A former collection has none: all its components stay among the unknown ones.
  - `problem`: the system or its packages could not be read; or at least 3 components whose command failed, being half of those with a command, without counting a
    silent one whose software was clearly not found; or 3 commands that became silent since the last **normal** collection, except when their detectors changed; or
    3 components with an open installation that are now unknown. It lasts as long as its cause: a problem does not become normal because it is still there the next
    day. A system without `dpkg` or `rpm` always has one. `Job.problem` keeps the reason, displayed on the page of the server.
  - `Job.memory`: the silent commands, also of what another component hides, and what was found but hidden ("ignored if present"). This last one has no installation, but was seen.
    `clues`: what a clue suggested once. It is not forgotten when the failure becomes worse, for example an error 503, then a refused connection. It ends when the software is found or
    *absent*, when the detector that gave it is changed or removed, or when an admin closes its installation. The changes of another component, or a time when this one is
    not active, do not end it.
  - The notifications and `is_complete` in the API still count what is set aside as unknown: a CVE is never told as fixed because of it.
  - **Limits**: a software that is installed with its service stopped, before the first collection, and that only has an HTTP detector, is set aside. A folder such as
    `/opt/vendor`, shared by several software, is a clue for each of them.
- The full version of a Docker image is its tag, or the version when the tag does not contain it:
  `16-alpine` stays the same after an update.

### Discovery (CAT-9)
An admin chooses the servers: one job each, never scheduled, and never shown to the other roles. `discovery/commands.py` has the fixed
commands, each one stopped after 15 seconds; `discovery/reading.py` reads the answers with pure functions.

| Command | What is kept |
|---|---|
| `systemctl show -p Id -p ActiveState -p FragmentPath -- '*.service'` | Name of the active services, without what follows an `@` |
| `ss -H -lntue` | Protocol and port, with the service that listens (from its control group) |
| `dpkg-query -S` on the folders of the services, or the names of the files `.service` that `rpm -qa` gives | Package of each service |
| List of the packages, as in a collection | Version and source package of these packages only |
| `docker ps -aq` (or `-q`), then `docker inspect --format`, or the script of `sudo`, as in a collection | Name of the image, and version of its tag or label |

- **Never read**: a command line, an environment variable, the name of a process, the content of a file. No other right than those of a collection.
- **A name is untrusted.** It is only kept if all its characters are in a short list (`PACKAGE`, `SERVICE`, `IMAGE`): neither a space, a quote,
  a joker nor a character that a shell reads. The others are counted and told, never displayed. It never goes into a command: it fills the form
  of a new component, after a second check, and only the admin saves or tries this form.
- **Ports**: those of a service that is not active yet (`.socket`), of a container or of another program are listed apart. When the program of one port cannot be read,
  a service without a port has *unknown* ports, not none.
- **Unknown**: a command that fails, is stopped, or whose answer is too long, cut or not understood, leaves its source *unknown* with its reason, and keeps what was
  known, with its date. Only a complete answer removes something. The servers that were never read are told too.
- **Suggested**: one line for each package that has an active service, each service without a package, and each image. Not when an active
  component looks for this package or image, found a package of the same source on this server, or was declared from this line, or
  has its name, and was found on this server in the same way: an image by a detector of images, a package or a service by a package or a command. A package `redis` says nothing of a
  container `redis`. Nor when each service of the package has the name of a component that a command found on this server, as `docker` for `docker.io`. A page read by HTTP is only enough for what was declared from this line. Else, the line stays, and says that no version of this component is known there: it was perhaps not looked for yet. An ignored line is ignored on every server, those of later too.
- **Limits**: a program that is not a service of systemd is only seen by its ports, without its name. Containers are only read with Docker:
  neither Podman nor containerd. For a service with instances, the package is the one of its model: `postgresql-common` rather than the server of PostgreSQL. A package
  is not suggested when an active component found another one of the same source on this server: the client of a software then hides its server. The ports that Docker publishes are those of
  its own service. A library, or a package without a service, is not suggested. An old `ss` does not name the services: the ports are then unknown.

### Catalog files
`load_catalog` runs after the migrations. It reads `catalog/starter.toml`, then `private/*.toml`, which
git ignores. An invalid file stops the deployment and loads nothing. The names already loaded are kept in
the database, so a component that was renamed or deleted does not come back.

For the same reason, a correction in `starter.toml` does not reach the components already loaded. When
it matters, a data migration replaces the former value, only if the component kept its name and the
exact former value, and records it in the audit log (`catalog/migrations/0005_system_detectors.py` and
`0006_package_names.py`).

### Default products
`catalog/products.toml` completes the starter with products of endoflife.date. It was made from the package and image identifiers of the site, then read one
by one: an identifier names a software, but its version is sometimes something else (a base image, a tag that is a date). Some common software has no such
identifier and was added by hand. For the others, a person declares the component.

- It is loaded after the starter and the private files, once. An entry is left out when a component has the same name, is
  this product, or searches for all that it would find. If a component searches for a part only (the image and not the package), the rest is added. A component that only uses
  the dates of a product does not count: a software found twice is better than one that nobody looks for. The command writes what it left out.
- An entry left out is remembered: it does not appear when the person deletes their own component. A private file can still use its name.
- Not seen as a repetition: a command that asks the same software, two patterns that only share some images, and a component added later.
  The person deletes the default one, and it does not come back.
- Nothing is changed in the existing components, except the names of their CVEs (`cve`) and `includes`, which follow this file as long as the component is the one that it added.
  Every other correction of this file only reaches the new installations.
- A new component gets its product by itself (EOL-2), and finds something at the next collection. The packages and the containers of a server are
  read once, whatever the number of components: only the four systems need a command more each.
- To update the file: read the identifiers of the new products, then check that the version of the package or of the image is the one of the cycles.

### Catalog on real systems
Tried on Debian 13, Ubuntu 24.04 and Rocky Linux 9. Every package name of
the starter catalog was also compared with the repositories of these three systems (EPEL included).

Doubtful detectors, to be handled with the CVEs :

- `golang` everywhere, `php` and `postgresql_client` on the Red Hat family: read by a command, even when
  they come from a package. The full version and the source package are missing.
- Docker images with a short tag (`traefik:v3.3`, `valkey:8.0`): the version stays `3.3`, without the
  patch level.
- `redis` and `dnsmasq` are also reported when only `redis-tools` or `dnsmasq-base` is installed.
- 18 components only exist in the repository of their vendor (`elasticsearch`, `gitlab`, `mongodb_server`,
  `terraform`, `vault`…). They were not all tried.

Time per server: about 2 s. With 8 threads, 160 container-backed servers of which 10%
were unreachable took 79 s, which gives about 8 minutes for 1,000 servers. The hour is exceeded when
more than about 20% of the servers use their whole limit of 2 minutes. This only counts the collections themselves: see "Work beside the jobs".

### Job queue
The `Job` table is read with `SELECT … FOR UPDATE SKIP LOCKED` by several threads per worker.
The number of threads, 8 by default and 50 at most, is set by `WORKER_THREADS`. Each one keeps a
database connection: a test checks that `web` and one worker fit in `max_connections`.

- A collection is stopped after 2 minutes. A job still running after 5 minutes lost its worker: it is
  marked as interrupted, its late result is dropped, and it can be restarted.
- A worker that is asked to stop finishes its running jobs first.
- A request is recorded in the audit log in the same transaction: one entry, with the names of the
  servers when there are several. A request that creates no job is not recorded.
- **Schedules**: every 15 seconds, the worker requests the jobs whose time has come. An admin can enable, disable
  or change each one, and run its task at once. A run missed during a stop is done once. Nothing is
  enabled by default. Requests of the worker are in the job runs, not in the audit log.
- **Time of a run** (`jobs/times.py`): a frequency of one day or more can have a time, in the time zone chosen for the schedule. The date
  is counted in this zone, so the run keeps its local time when the clocks change. 02:30 becomes 03:30 the day it does not exist, and the
  first 02:30 counts the day there are two. Without a time, the interval is counted from the last run.
- **Scheduled collections**: one job for each server that is neither suspended nor decommissioned, at most every 2 days, because a server is late after 3. They can be limited to
  tags. When all these tags are deleted, nothing is collected, and the page says so: a schedule never extends to servers that nobody chose. A server
  already queued or running gets no second job. Deleting a tag
  tells which schedules it limits, before and in the audit log. The page counts the last collection of each server. The first host key follows the rule of the profile, like any collection.
- **Work beside the jobs** (`OFTEN`): the schedules, the comparisons to request, the notifications. The worker does it every 15 seconds, and after each job that
  is not a collection: an import has several steps. After each collection, it took 1.4 s with 1,000 fictional servers and 40,000 installations, and 64 simulated
  collections lasted 107 s instead of 15. It now takes 0.1 s: the versions are read once each, not once per server.
- The worker records a heartbeat every 15 seconds. After 60 seconds without one, the interface warns
  that jobs stay in the queue, and the container is reported as unhealthy.

### EOL matching
Suggestions are ranked: product named by the catalog, then name and alias, then package and Docker image
identifiers of endoflife.date. A component follows one product at most.

- **Automatic** (`lifecycle/automatic.py`): the product named by the catalog, or the only one with the same name, unless, for the
  same name, a package or an image says another one. A package or an image alone is a suggestion. The worker does it every 15 seconds, and only
  reads the rest when a component or a product changed.
- An agent or a client is another software than the one it is named after. When a person entered the end of a version, no product
  is chosen automatically: it would replace this date.
- An automatic choice is removed when the component changes, never because the site adds a doubt.

- **Dates always name the product they come from**, on every page that shows one. A component can follow
  the product of another vendor. In particular, Percona Server is detected by `mysql_server` and
  `mysql_client`, and uses the dates of MySQL: endoflife.date has no Percona product, and this is a
  decision of the project owner. So do `xtrabackup` and `mysqlsh`.
- The age of the data is displayed with the dates, with a warning after 7 days or after a failed import. The
  older of two dates counts: the import, and the publication by endoflife.date.

### EOL state
`lifecycle/state.py` computes the state each time it is displayed. Nothing is stored, so it follows every
change of version, cycle, date or day.

- Versions are compared segment by segment, and the most precise cycle wins. Two equal answers are none.
- *End of life* from the date itself, *ending soon* within 6 months, *supported* later. Without a match, a
  cycle, or a date that can be used, the state is *unknown*, with its reason.
- `isEol: false` without a date only says what was true at the publication: the state is *unknown*. So it is
  when the date and the flag contradict each other.
- When the data is more than 30 days old, *supported* becomes *unknown*.
- The last version published in the cycle is displayed with its date. It is only compared with the installed one as told in [Dashboards](#charts-and-dashboards-by-category): a package of a distribution is
  corrected without changing its version. A value that cannot be read is *not known*, and refuses nothing else.
- endoflife.date publishes three dates: `eoas`, `eol` and `eoes`. For Debian, they are the security support,
  LTS and ELTS. `eol` counts by default, and the end of `eoas` is always displayed.
- A version entered by a person is only used when the component follows no product. Its dates have no maximum age. Without its end, the state is *unknown*,
  and the component still waits for a decision.

### Origin of the packages
A distribution can maintain a version that its project has abandoned. The state depends on who provides
the software:

| Provider | State |
|---|---|
| Distribution | The one of the system. The date of the project is a note |
| Other repository, Docker image | The one of the project |
| Not certain | The one of the project, but *unknown* instead of *end of life* |

- **APT**: `apt-cache policy` gives the repository of the installed version. Only `main`, for the release
  of the system, is the distribution. Ubuntu `universe`, backports and extended support are not certain. The
  field "maintainer" is not used: packages of the PostgreSQL project say "Debian" there.
- When an update is waiting, the installed version is in no list. It is given to the distribution only
  if no other repository has the package, and if the upstream version is the same.
- **RPM**: only the vendor of the package is known. BaseOS, maintained to the end, looks like AppStream,
  which is not: packages of the Red Hat family are not certain, except on Fedora. `dnf` knows the repository,
  but writes a log in `/var/tmp` of the server for each call, so it is not used.
- Software read by a command or over HTTP is not certain, except the system itself.
- The names sent to `apt-cache` are those of the detectors. Each one is quoted, after `--`, including patterns
  such as `[0-9]*`. The names printed by `dpkg-query` go through a pipe, never through a shell.
- A failure leaves the origin unknown. The versions remain valid.

Limits: Debian LTS does not cover every package of `main`, and this is not detected. A repository can
also declare the origin it wants.

### Internet access
Only the jobs of the worker contact the Internet, through `config_store/internet.py`. `web` only asks for the name of a contact point, when it is saved. A test refuses any
other use. This is a rule of the code, not of the network: `web` keeps a way out, because it tests SSH
connections.

- HTTPS only. The certificate is always checked, without any option to disable it.
- No redirect is followed. The size, the unpacked size and the total time of an answer are limited.
- The whole list of products is downloaded, never one of them. The request is the same for every
  installation: no component, server or version. The site only sees the public IP address. Pages have no
  link to endoflife.date, because a click would name the product.
- The answer is untrusted: format, count, names, lengths, types and dates are checked. Links, commands and
  free texts are ignored.
- A wrong, truncated or older answer, or one without half of the known products, changes nothing. A single
  product that is wrong or missing keeps its former dates and is flagged. An import is one transaction.

An admin can set an outbound proxy in **Internet access**. The variables of the machine, such as
`HTTPS_PROXY`, are ignored, and a failure of the proxy never leads to a direct attempt.

- Its password is a secret like the others: encrypted, write-only, absent from logs and the audit log.
- It must be entered again when the address or the username changes, so that it is never sent to another
  host. It is erased with the username or the address.
- Only `http://` proxies are supported, with `CONNECT`. The password then travels in clear text to the
  proxy: the page says so before and after it is saved. The proxy sees the host name, not the content.
- A proxy that decrypts TLS with its own authority is refused, as any invalid certificate.

### CVEs of distribution packages
Complete databases are downloaded, then compared here. An API such as the one of OSV would receive the name
and version of every package.

| System | File | Host | Content |
|---|---|---|---|
| Debian | Security tracker, 18 MB compressed | `security-tracker.debian.org` | Fixed, not fixed, undetermined |
| Red Hat Enterprise Linux, Rocky Linux, AlmaLinux | OSV archives, 32, 7 and 8 MB | `osv-vulnerabilities.storage.googleapis.com` | Only what an update fixes |

- Each file is the same for every installation. A site only sees the public IP address, or the one of the
  proxy, the time and the name of the file.
- The files of OSV for one release of Debian (`Debian:13`) have not changed since 2024: they are not used.
- **Import**: one job, so one import at a time, and one transaction per database. An answer that is wrong,
  older, almost empty, or less than half of the former one, in total or for a release, is refused and closes
  nothing. A release that disappears is no longer covered: its packages become *not checked*.
- **Archives** are read in memory. Nothing is extracted, the names of the entries are not used, and the
  number of entries, the size of each and the total are limited while reading. A compressed answer has a
  limit on its unpacked size too.
- **Comparison**: the rules of `dpkg` and `rpm` are written in `vulns/versions.py`. The tests compare
  them with `dpkg` on 4,000 generated pairs, and with recorded answers of `rpm` on 6,000 pairs. 24,000 pairs of
  real versions had not revealed an error on `0~deb13u1`: generated pairs contain more special cases. On five packages, the result for Debian was the one of the API
  of OSV.
- **Debian**: source package and its version, which can differ from the installed one (`5.2.37-2+b10` is
  built from `5.2.37-2`). Only packages that certainly come from the distribution are compared.
- **Red Hat family**: the vendor written in the package must be the one of the system. The name of the
  package and of its source are both searched for, because the archive of Rocky Linux does not list every
  package. That archive is also incomplete: on an old image, 639 of the 713 pairs of package and CVE listed by
  `dnf` were found, and none in excess. Half of the others are old CVEs of `curl` listed again. The page says that
  the data is incomplete. For AlmaLinux, all 673 pairs were found. Packages of a module are *not checked*: its
  stream is not known. Extended updates (EUS) are not taken into account, so a fix published only there is
  reported as missing.
- A CVE often has one update for each minor release. All of them are kept: a version of 9.3 can be higher than
  the update of 9.2 without having the fix. When the minor release is not written in the version, the
  highest update decides.
- **Running kernel**: `uname` must name an installed package of the distribution, with exactly the same
  version. A linked kernel is a package of the distribution, so it also follows its system for the end of life.
  Otherwise (update without a restart, container, custom kernel, and every kernel of Ubuntu, whose `uname -v` does not have the version of the package),
  it is compared with the NVD: see *CVEs counted apart* below.
- Servers with the same version of a package share its findings (**CheckedPackage**). They are compared after
  each collection and each import. A finding that no longer applies is closed, and a new one is opened if
  it comes back.
- **Change of the rules**: each result keeps the number of the rules that gave it (`RULES`). After an update that
  changes them, the worker compares everything again when it starts, with the data already imported. Until then,
  "no known CVE" becomes *not checked*.
- After 7 days, the age of the data is a warning. After 30 days, "no known CVE" becomes *not checked*.
- **Memory** of the worker, measured with 8 threads: 80 MB at rest, 598 MB at most during an
  import (20 seconds), 658 MB with 70 collections at the same time, none of which failed. It then goes back to 200
  to 300 MB. Plan 1 GB for the worker.

### CVEs of other installations
Third-party repositories, Docker images and binaries, with the public JSON 2.0 files of the NVD. Checked on
2026-12-27, on the files themselves, on [the announcement of the NIST](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth)
and on [the page of the files](https://nvd.nist.gov/vuln/data-feeds):

- One file per year since 2002, 265 MB compressed and 3.1 GB in total. A file is only published again when it changes.
  `modified` holds the CVEs changed in the last 8 days, 3 MB. Each file has a `.meta` with its date, its size and the
  SHA-256 of its unpacked content. The former 1.1 files were removed in August 2025.
- No key is needed, and nothing is asked about a product: the API would receive the name of each one.
- Since April 2026, the NIST only analyzes the CVEs that are known to be exploited, or that concern software of the
  US government or critical software. The others stay `Deferred`. It does not add its score when the author of
  the CVE gave one.

| CVEs, without the rejected ones | 2024 | 2025 | 2026 |
|---|---|---|---|
| Total | 38,523 | 43,812 | 117,969 |
| Without a product of the NVD (CPE) | 22% | 40% | 62% |
| Without any score | 4 | 408 | 6,029 |

- **Without a CPE**: every one of these CVEs has the field `affected`, with the vendor, product and versions
  written by its author. The names of a component are chosen for the CPE and for this field. Three
  results: affected, not affected, and *to review* when the version cannot be compared (`n/a`, free text).
- "No known CVE" needs names without doubt, recent data and nothing to review. Anything else is *not checked*,
  *not complete* when a part was compared, or a number *to review*.
- **Without a score**: the score of the author is used, with its source. Without any, the CVE is *not scored* and
  has its own place in the lists: it is never P4.
- The site refuses some automatic requests: the web pages answered 403, the files did not. The client keeps
  its own name, and a refusal is displayed as a failure.

Import (`nvd`):

- **Complete import**: nothing is downloaded before a person confirms it. There is one job for each file, the most
  recent year first, and one transaction for each file. After a stop, the worker continues with the file that was
  not saved. A file that fails does not stop the others, and *Try the missing files again* only asks for them.
- **Updates**: `modified` can only be scheduled, or run, once every yearly file is imported.
- **Interruption of the updates**: the date until which every change is known is saved (`covered_until`). When more
  than 7 days separate it from `modified`, whose window is 8 days, that file is not applied: the complete files are
  checked first, without a new confirmation, and only those that changed are downloaded.
- **New year**: the list of the files follows the date. In January, the file of the new year may not be published:
  it is displayed, the other years are used, and each update looks for it. From February, its absence means that
  the data is incomplete.
- **A CVE** is only replaced by a more recent description, so the order of the files does not matter. It is never
  deleted. The status is saved, with the reason of the NVD when it is *Rejected*: the comparison closes the
  results with this reason.
- **Reading**: the compressed file is written to a temporary file without a name. A first reading compares it with
  its SHA-256, a second one decodes one CVE at a time. The size of the file, of its content and of each CVE are limited.
- **SHA-256**: it detects a damaged file. It does not prove its origin, because it comes from the same site: whoever
  controls the site can change both. The origin relies on the certificate, a fixed host name and no redirect.
- **Refused files**: wrong format, number of CVEs different from the one announced, CVEs of another year, older, or
  less than half of the former one. A CVE whose content cannot be read is saved as such, and never ignored.
- **Disk**: 3 GB must be free where the worker runs, or the import stops with a message. The worker cannot see the
  disk of a database placed on another machine.
- **Measured** on the real files, with 8 threads: 454,387 CVEs, all readable, in less than 4 minutes of work, of
  which 37 seconds for 2026. The memory of the worker is 82 MB at rest, 153 MB at most on 2026, and 198 MB with 60
  collections at the same time. The database takes 620 MB, and PostgreSQL uses up to 700 MB more for its log. A worker
  killed during a file saved nothing of it, and continued after 5 minutes. Two files `modified`, seen the same day,
  were dated two hours apart; the second one was available more than 20 minutes after its date.

Comparison (`matching`):

- **What is compared**: the installations that no distribution maintains. A package of a distribution keeps the
  database of its distribution, because a fix ported to it does not change its version.
- **Uncertain supplier** (EPEL, backports, unknown repository, command without a package): it can port fixes too. Its
  results stay displayed, with a warning.
- **Names**: the same software has several names (`apache / http_server` for the NVD, `apache software foundation /
  apache http server` for its author), and the same name has several owners. Each pair of vendor
  and product is chosen, automatically or by a person. The suggestions come from the CPE of the product of endoflife.date, from the same name, and from the
  names used in the same CVEs. A whole vendor can be chosen: Go publishes one product for each module. Products newly
  selected are never ignored: "Choose automatically" and "No product applies" are then refused.
- **Automatic choice** (`matching/automatic.py`), by the job of the comparison, before it compares. The first criterion that finds a
  product gives the first names, and the last one completes them:
  1. the field `cve` of the catalog, where `vendor / *` is a whole vendor. A name that no CVE uses is ignored, and displayed;
  2. the CPE of the product of endoflife.date, when the name, a package or an image of the component is also this product. The
     field `eol` is not enough: it can only be the source of the dates;
  3. the same name, when it has one vendor, or vendors all linked by CVEs that name several of them. `agent` or `client` in
     the name of the component is another product;
  4. other names of these products: the same product and vendor, or at least half of their CVEs in common. This keeps
     `apache software foundation / apache http server` and leaves `oracle / http_server` out. The end of a name that is a
     free edition (`open source`, `oss`, `foss`, `community`, `ce`, `free edition`) or a version (`7.4`) does not count, in any
     order, with `edition`, `server` or parentheses. `ce/ee` names both editions: it is the product too. The names of one
     vendor are followed from one to the next;
  5. the name that only the authors use, even without a common word: `nodejs / node`, `mariadb / server`, `python software foundation /
     cpython`. At least 5 CVEs that an author describes with this name alone are given by the NVD to the chosen product alone, and the NVD names
     the product in 90% of those that it analyzed, the ones of systems and devices too. A name with more than 50 times as many CVEs with other
     names as with the product is not read. From 3 CVEs and half of them, a person decides, and always for a paid edition. Without it, what the
     author wrote is ignored, and a CVE that the NVD has not analyzed is not seen.
- **To decide**: no name was found, or a name that was not chosen has a CVE that can concern an installed version: the same name,
  or perhaps another name of a chosen product, with too few CVEs in common, or its *enterprise* or *pro* edition, except its CVEs
  that are only about years (`2019.8`) when the installed version is not one. Then nothing is
  "none found". A product left out by a person is only compared with the versions installed since.
- **Decision of a person**: on an automatic list, they add or leave out products. Only what was displayed can be left out. "No
  product applies", and the lists made before the automatic choice, are never changed: new names are signaled, and nothing is "none
  found" until a decision.
- **Before the worker**: when a version, the component or its product changed since the evaluation, nothing is "none found".
- **Names added later**: the page sends back the key of the last name that existed when it was displayed (`Decision.known`). Those that an import adds
  while a person decides are signaled after the decision, as the later ones.
- **Name that no CVE uses any more**: the NVD can correct its products. The chosen name stays, but it waits for a decision, and nothing is "none found" for it.
- **Page displayed before a change**: "No product applies" is refused when a product that was not displayed is chosen or waits.
  Every decision, except "Choose automatically", is refused when the detectors are not those that were displayed any more.
- **Limit**: another word in the name is another product, even when it has the same code: `nginx plus`, `mysql cluster`, `elasticsearch
  x-pack`, unless criterion 5 says that the NVD gives its CVEs to the product. The catalog names those that count, such as `centreon / centreon_web` and `puppet / puppet_agent`.
  Microsoft writes one name for each branch, `.NET 10.0 runtime` or `.NET 10.0 installed on Linux`: the catalog names them, to complete with each new branch.
  No rule reads "runtime": for other software, it is another product than the tool of the same name.
- **Framework of Laravel**: it has other version numbers than the image (`13.49` and `13.11`), so `laravel / framework` is *Contains code of*, and its CVEs are to review.
- **Names used once or twice** are not proposed. Tried on a catalog of about 200 components: dozens of wrong names, such as `openbsd` for Apache.
- In the list of a person, a name of criterion 5 that can concern an installed version is signaled and suggested. Once left out, it is only signaled again for a new version.
- **Limit**: a name that only one vendor has is chosen, even if it is another software. The products are always displayed, and the
  field `cve` of the catalog or a person corrects it.
- **Evaluated again**: the inputs and the last change of the CVEs are saved with the decision. When only the CVEs changed, the
  names are read again if one of them is concerned, and an automatic choice is never removed. Without difference, nothing is
  written.
- **Versions that do not look alike**: the installed major version is in none of the limits of the last 50 CVEs of the
  product, and none of all its CVEs can concern the installed version, even "to review". "Select all" leaves the product
  out: no CVE is hidden by it.
- **New decision**: asked again when the detectors change and a person had chosen. The number of
  waiting components is on the home page.
- **Index of the names**: each CVE has a short list of keys with a GIN index. The search of a name in the contents
  took 3 to 17 seconds. It is written with the import, or built once from the CVEs already saved.
- **Malformed CPE**: the vendor and the product come first, and are read even when the end is cut or has a field too many.
  It never makes the CVE lose its other names. The name is only sure when the author gives the same product beside it: the
  25 malformed CPE names of the published data all do. Otherwise the CVE is unreadable.
- **Old format of a CPE**: an author can write `cpe:/a:vendor:product:version`, as Red Hat does. The vendor and the product are read, and without the
  part and the vendor (`cpe:/product:1`), only the product. Any other text makes the CVE unreadable. The NVD never writes it.
- **Unreadable CVE**: it keeps the names it had, so it is *to review* for a version compared for the first time too. As its
  products are not all known, it can concern any component: the number is displayed, and nothing is "none found".
- **Answers**: affected, affected according to the author, *to review*, not affected. A doubt is never "not affected":
  incomplete version of an image (`8.4` when only `8.4.0` to `8.4.4` are affected), text that is not understood,
  condition on another product, disagreement between the NVD and the author. A clear "no" of the NVD beside a text of
  the author that is not understood is to review too.
- **Branch as a bound**: `5.2.x` or `5.2.*` starts at `5.2.0`, and ends with the last version of the branch. "After
  `5.2.x`" and "before `5.2.x`" are not clear for a version of this branch: it is to review. "Before `5.2.*`" is the
  whole branch, as in the format of the CVEs.
- **Changes of status**: an entry of the author can say "fixed in 1.4, affected again from 2.0". The format asks for an ascending order, but Vault, Nomad and
  PAN-OS give the most recent one first. When the order is not certain and the changes that the version reached do not agree, it is to review. The order says nothing when they agree.
  A change that is not understood counts as "affected": the first status alone would hide it.
- **Text with words**: `<version> and prior` and `<version> and earlier` are read as "up to this version". The sentences below are read too. With
  any other word, the text is not understood. Such a text never gives "not affected" without a clear "no" of the NVD.
- **Sentences and unknown versions**: `Tool 9 9.0.0.M1 to 9.0.30`, `all versions prior to 6.15.0 and 8.14.0`, or an author who says
  *unknown* for the versions that are not listed. A version inside what they say is affected. For any other one, they are only a doubt that the NVD can end: it must say clearly that the version is
  not affected, about the same product, and the version must come after a fix of its own branch, or after all those that are named. Limits without
  a start, such as "prior to 6.15.0" or "0.0.0 to 6.15.0", say nothing about the next branches, unless they name several major versions. A text of more than 300 characters is never cut: it is not understood. A branch that the author does not name, "and later", or an unknown word stay to review. A sentence never weakens a "yes" of the NVD.
  **Limit**: with a name of criterion 5, such as `nodejs / node` for `nodejs / node.js`, the product is not the same for this rule: the CVE stays to review.
- **After the fix of its own branch**: an author often adds a wide range to the one of each branch: `1.30.0 < 1.30.9`, then `0.8.21 < *`. For 1.30.9,
  the wide range is only a doubt, that the NVD can end. In the same way, `8.4.0-8.4.12` and `9.7.0-9.7.3` say enough about 8.4.13 when the NVD
  confirms it. When the wide range has an end (`1.29.2 < 1.31.6` beside `1.30.4 < 1.30.5`), the author chose it: the CVE stays to review, even with a "no" of the NVD.
  Every range that starts or ends in the branch must end before the installed version. A branch that is not named changes nothing.
- **Version that is not listed**: an author who names single versions or branches (`1.4.x`), without a default status,
  says nothing about the others. An older one is to review. A later one is to review too, unless the NVD says that it
  is not affected, about the same product: its "no" about the server says nothing about the client. Without an
  analysis of the NVD, the CVE stays to review. An author who gives a limit (`< 2.4.10`) is trusted for what is after
  it.
  **Limit**: the "no" of the NVD is trusted. If its range is wrong or too short, the CVE is hidden. Known cases, found with the lists of the
  publishers: old branches of Node.js 4 and 5 and of Tomcat 8.0, of which the NVD names a few versions, and `CVE-2026-132614` for Tomcat 9.0.0 to
  9.0.18: the CVE itself starts at 9.0.19, the page of Tomcat at 9.0.0.M1.
  A first fix that was not enough gets a new CVE, which is displayed: `CVE-2026-25854`, then `CVE-2026-117517`. An earlier version of this document
  said that such a CVE was hidden for Tomcat 9.0.116 to 9.0.123. It was wrong.
- **Copy of the author**: the NVD often gives a second table with the versions of the first one, and "unknown" for every version that is not
  listed. When the first one says that these versions are *not* affected, the second one adds no doubt. Both must have the same versions, no
  platform, and different vendors. `1.22.0` can stand for `1.22.0-0`. A text that is not understood keeps the doubt, and a copy that says
  "affected" always counts. The first table must be the one of the
  author of the CVE, and the second one of another organization: the import keeps who wrote each one. When it is not known, the doubt stays.
  **Limit**: the names are not compared, because they are often different.
- **Files read again**: each file keeps the version of the reading. When the application starts to keep more, the next update reads the complete files again,
  once. A CVE is then replaced by the same description, read better.
- **Vendor written as the product**: `[UNKNOWN] / golang` for the author, `golang / go` for the NVD. The "no" of the NVD counts for an author without a
  vendor, when its product has the name of the vendor of the NVD, and the NVD names no other product of this vendor for the CVE, not
  even as a condition. This rule chooses no product: it only compares those already chosen.
- **System of the author**: when every table of the author of the CVE about the chosen products only names other systems, and another organization says that this version is affected, without the
  system (`CVE-2024-24787` of Go, for macOS), the CVE is to review instead of affected. It is never closed.
- **Another product of the same vendor**: the NVD writes `oracle / mysql`, and the author *MySQL Shell*. The CVE stays affected, and the page names the other
  product: it can also be a function of this one, such as *Grafana Alerting*. A person can mark it as not concerned.
- **Nothing about the version**: the NVD names the product without any version, or the author only names other branches. These CVEs stay to review, with this
  reason, and come after the others of the same priority. The page of a version gives the number of CVEs to review for each reason, when there are several.
  A mark does not keep these reasons, nor the one of another product (`lasting_reason`): the result is the same, only better explained.
- **Same product**: `mysql_server` and `MySQL Server`, or `apache / http_server` and `Apache HTTP Server`. Only the name of
  the vendor, the word "server" and a free edition or a version at the end are ignored: `C++` is not `C`. With any other difference, the "no" of the NVD does
  not count. **Limit**: two vendors with the same name of product are not told apart, when both are chosen.
- **Misread texts**: `v2.4.0-v2.4.41` is a range. What may be a range is never read as one version
  (`2.4.41_and_earlier`, `2.4.0~2.4.41`, `v2.4.0-v3`, `go1.20-go1.22`, `2.4-2.9.1`, `0-2.4.41`). `2.4.24, 2.4.25` is read as two versions, only when each one is complete and there is no other word. Such a text can also name the fixes: only a clear "no" of the NVD closes the CVE, whatever the default status is. `7.0-9`, `2.4.0-41` and
  `8.0.36-28.1` can be a version and its build: for an author, a version between the two numbers is to review.
  `= 1.4.0` is read as `1.4.0`. Every dash of Unicode is a simple dash. A number is never cut before a sign that is not
  known: `1.2.0/1.9.0` is not understood. A range that contains nothing (from 3.0 to 2.0), a date or a commit beside a version, and several fixes in one entry
  are to review. So is `5.2.0.1234` when `5.2.0` is affected: it can be a build of it.
- **Usual ways of writing**: several "up to" together are one limit for each branch (Oracle). The same start and
  end means "up to" (Node.js): an older version is to review, even if the NVD copied the single version. A habit is
  never enough for a "no": the NVD must say it too.
- **Versions**: `8.4.21-22` is a build of `8.4.21`, and is compared with it, or with another build.
- **Systems**: every server is a Linux. A CVE that only concerns Windows, macOS or another system is not kept.
  Every word of the platforms must be known for that: `Windows, Linux` or an unknown word keeps the CVE.
- **Error on one component** (`matching/failures.py`): its choice, its included code or one of its versions. What it was saving is cancelled, the others are
  compared, and the job names it in "Not determined". Until a comparison succeeds, nothing is "none found" for it: its pages say that an error stopped the comparison, and
  still show the CVEs found before. It is tried again after 5 minutes, 15 minutes, 1 hour and 6 hours, then once a day. A new version, a change of the component or of its
  products, and a start of the worker end the wait. New data does not: it comes every two hours. A job that fails or stops as a whole (the database) waits in the same way, but one hour at most: it stops the others too.
  **Limit**: a component that would last longer than a job is not isolated, only tried less and less.
- **Job**: the worker requests a comparison when a decision, a version, the rules or the CVEs changed, and only reads
  the CVEs changed since the last one. Nothing is compared during a complete import.
- **"None found"** names the chosen products. It needs every year, data of less than 30 days, the same detectors and
  a comparison that is up to date, and no unreadable CVE. The number of CVEs that name no product is always displayed.
- **Names of packages** (`packageName`): a distribution gives itself as the product, and the software as the package, such as `nodejs:20/nodejs` of Red Hat.
  When a CVE names no chosen product, but a package of this software, it is *to review*, whatever the entry says: its versions and its "not affected" are
  those of its own build. It is often about code inside the software: `CVE-2026-23745` is only published for node-tar, which the npm of Node.js contains.
  These names are listed apart (`Listing.packages`): they are never proposed, and never change the automatic choice. The path of a repository
  (`github.com/someone/go`) is not such a name. The packages of a software have the name of a chosen product, with or without its edition, of the
  component, or of one of its packages and images in the detectors (`httpd` for `http_server`). A common word (`docker`, `agent`, `server`) or a single letter (`r`)
  counts too: it only gives a few more CVEs to review. They are saved with each version compared: another detector compares it
  again. A component without any chosen product is not compared: its page gives the CVEs that name its package. **Limits**: a container (`rhel10/nodejs-22`)
  and the package of a language (`@example/tool`) are not read, and a package whose name is in none of these places is not found.
- **Included code** (`matching/included.py`): the field "Contains code of" names a component, whose chosen products are used, or a
  `vendor / product`, completed with its other names. Optional words are searched in the description of the CVEs; one without
  description is kept. The versions are only compared when both have the dates of the same product of endoflife.date, so the same
  numbers. Otherwise, every CVE that is not rejected is to review. When its products are not known, the page says it. The catalog file
  sets the field until a person changes it. It is not followed from one component to the next.
- **Limits**: the NVD can name a single version for a CVE that has no table of its author, when the publisher says that every version is affected
  (`CVE-2009-4487` of nginx, disputed): it is not displayed. A fault of a component included in another one, is published under its own name and is not found: `undici` in Node.js, Commons FileUpload in Tomcat
  (`CVE-2025-48976`, before 9.0.106, 10.1.42 and 11.0.8), or zlib (`CVE-2022-37434`), OpenSSL, curl and Kerberos in MySQL. *Contains code of* was measured for these
  last ones, and is not set: every version would have 6 CVEs to review for ever for Tomcat, and 705 for MySQL. A name that only the authors use, and that
  no analyzed CVE links to the product, is not found either: the field `cve` of the catalog names those that are known, such as `moby / moby` for Docker. The CVEs that name no product (3,543) cannot be found.
- **Checked** against the lists of the vendors, on three versions of each: every CVE of Apache HTTP Server, of the
  standard library of Go and of Node.js was found or is to review, except those of other systems and of `undici`.
- **Measured**: index of 454,387 CVEs built in less than 2 minutes, 95 MB of memory, about 140 MB in the database. 9 versions
  compared in about 1 second. With 300 servers, the search of what must be compared takes 60 ms.

### CVEs counted apart: kernel without a known package
A distribution ports the fixes without changing the version, and the NVD only knows the version of the project. Compared with it, the
current kernel of Ubuntu 22.04 has about 21,000 CVEs, most of them fixed: the ones to act on cannot be found among them. Decided:
these CVEs stay compared and displayed, but have **their own number**.
- **Which ones** (`exemptions.rules.is_unlinked_kernel` and `is_apart`): those of a kernel read by `uname`, that is not linked to a package, and
  that is compared with the NVD, and whose chosen product is the one of Linux: another system that `uname` describes is not concerned.
- **Always with the open ones**, so in every number and every alert: known to be exploited, P1, without an EPSS score of the last 30 days (CVSS
  alone never says that a CVE is P1, and an old score proves nothing), a score that could not be read, and those for which it is not known if they are exploited. In doubt, a CVE is never set apart.
- **Where**: each line that gives a number of open CVEs for a server, a software or a version also gives the number apart, on this line: in the pages, the rankings of the home page, the files and the API. A ranking only has 8 lines: one with 0 open CVE and some apart is kept before those that have none at all. What speaks of a whole page (charts, totals, `/cves/`) has it at the top, and says beside its number that it does not include them. `/cves/?counted=apart` lists them.
  The sum of both is the former number: a CVE that is also open elsewhere is only counted there. Its line in `/cves/` and in the file then gives the
  number of the other servers where it is counted apart, such as an Ubuntu beside a Debian, and the top of the page says how many CVEs are in this case.
- With nothing else, a server or a version never displays "no CVE" or "none found". Its CVEs are not complete, in the files and in the API,
  so that an application that only reads the open ones is warned.
- **Messages**: these CVEs are not told one by one. Whatever the threshold, one line gives their number for each version, once, then for each
  server that gets this kernel. Each message about new CVEs repeats the number. A message that is too long says how many of these lines it leaves out, and for how many servers. One that becomes P1 or known to be exploited is told like a new one.
- A person can still mark them: they are then with the marked ones.
- **After 30 days without a new EPSS file**, or when the date of the scores is not known, all of them go back to the open ones: about 21,000 for each kernel of Ubuntu. The messages then only tell those that reach the threshold of the notification. Importing EPSS again puts them apart, and the line of each version is told a second time.
- **Limits**: only for the kernel. The one of CentOS or Oracle Linux, linked to a package, is still compared with the NVD without this. A CVE
  apart can be a real one: a custom kernel, that nobody corrects, has the same rule, because nothing distinguishes it.

### CVEs marked as not concerned

- **The results are not modified**: `Finding` and `Result` stay what the comparison found. The marks are added when a page
  is displayed. `total` counts the marked CVEs too, so "none found" is impossible because of them.
- **Valid for**: component, origin, complete version, and the source: the release and the package of the distribution, or
  the NVD. A package and an image with the same version are two decisions.
- **Rights by tag**: a mark keeps the tags that its author had, or nothing for an admin. It hides the CVE on the servers that have one of them now. When the servers with
  the same version are not all covered, `Fleet` separates them in several entries, so that each number stays right. The check of the servers that the
  author cannot see is done again when the mark is saved, and only answers yes or no. An admin can decide for more servers: the former mark is then closed.
- **Same result**: the mark keeps the result known at the decision (kind, reason, fixed version, "unimportant") and
  compares its value. The numbers of the rules, of the import or of the rows are not used: a new comparison with the
  same result keeps the mark. A CVE that is not found any more keeps its mark, which applies again only with the same result.
- **Limit**: the score, the affected versions and the description are not part of the result kept with the mark. When only
  they change, the mark stays, except for a CVE that becomes P1. For a package of a distribution, the version that has the fix is part of the result.
- **Exploited**: read in the data of the NVD, for the packages of the distributions too. Not known is not "no": the
  confirmation says it, and the mark is in question as soon as the CVE is known to be exploited.
- **In question**: computed each time a page is displayed, then saved by the worker, with an audit entry. A page never waits for the
  worker to show that the CVE is open again. Once saved, the mark never comes back by itself.
- **End**: the worker closes a mark when no open installation can still have this version. A release or an origin that is
  not determined is a doubt, and closes nothing.
- **Not verified**: the mark is linked to the installations displayed at the decision. Any other one is not verified,
  even a server that left the version and came back.
- **Confirmation**: the form contains a digest of the CVEs, their results, their priorities and the servers displayed. If one of them changed
  meanwhile, nothing is saved and the page is displayed again.

### Theme
`static/style.css` has the colors of the light theme, and `static/dark.css` those of the dark one. `base.html` gives the media of the second file: the
one of the system at first, or `all` and `not all` after a choice, which `config/theme.py` keeps in a cookie of the browser. It is not in the account: two screens
of the same person can differ. No JavaScript is needed, and the button is displayed where the languages are.

### Languages of the interface
The code writes English. A text is only translated when it is displayed, so the database, the audit log, the API and the
webhooks have a single language, and a text that was stored a year ago follows the language of the person who reads it.

- **Pages:** the texts are in the tags `translate` and `blocktranslate`. Everything that comes from the code (label, reason, message, state) goes
  through the filter `tr` of `config/language.py`. `{% colon %}` writes the space that French has before a colon.
- **Sentences with values**, such as `Server web-1 saved.`: `config/sentences.py` lists them, with `{name}` for a value. `tr`
  recognizes the sentence, translates it, and puts the value back without touching it. A text that is not known stays in English.
- **Forms and messages:** `templates/django/forms/` and `MessageStorage` call `tr`. The name of an object in a list of choices is
  not translated. A help text is escaped, unlike in Django.
- **Choice:** a form in the header, protected as every other one. The account first, then a cookie for the page of the login, then English. It
  is a preference: the audit log does not have it.
- **Files:** `locale/fr` and `locale/es`. The compiled files are committed, so that the image needs no tool. To add or change a text:
  write it in English, add its line in both `django.po` (and in `config/sentences.py` with values), then
  `uv run pybabel compile -d locale -D django`. `tests/test_language.py` names what is missing.

## 5. Security

| Risk | Answer |
|---|---|
| Stolen database | Encrypted secrets; the key lives in the environment and is backed up separately |
| Server impersonation | Host key approved before a password is sent; a changed key blocks |
| Malicious detector | Admins only, logged, non-root account |
| Compromised monitored server | Output size limited, treated as text, escaped on display. The names of a discovery are checked against a list of characters |
| Webhook used to read an internal site | Admins only, HTTPS with a valid certificate, answer never displayed. The machine itself and the stack are refused |
| Session theft, brute force | HTTPS, secure cookies, HSTS, account lockout |
| Compromised or intercepted data source | Certificate always checked, no redirect, limits, validation before saving |
| Script injected in a page | Automatic escaping, and a Content-Security-Policy that allows no script |
| Compromised dependency, image or CI action | Locked dependencies, weekly audit, images pinned by digest, actions pinned by commit, search of the known CVEs of the images, read-only CI token |
| Account or token that reads the servers of others | Tags of each one, applied to every query, nothing by default |
| Internal name published by mistake | Optional pre-push hook with a private list of terms. It also refuses every private address, but a few fictional ones, written one by one, in `tests/test_addresses.py` only |
| Backup changed by somebody, or by a worker that was taken over | Read by a role without rights, and refused if it has something that runs by itself: see "Restore" in the section about the backups |

**Known limitation:** allowing `docker` through `sudo` is close to giving root access to the server. A script without any argument is allowed instead.
`docker exec` is optional, and best avoided when the tag or label is enough. Details are in
[ssh-account.md](ssh-account.md).

## 6. Deployment

| Compose service | Role | Exposed |
|---|---|---|
| `proxy` | Caddy: terminates HTTPS, redirects HTTP | Ports 80 and 443 |
| `web` | Django application | No, internal network only |
| `worker` | Jobs and schedules | No |
| `migrate` | One-off database migration at startup | No |
| `db` | PostgreSQL | No |

- **Certificates**, chosen with `CERTIFICATE`: `automatic` (public domain, or `localhost`), `files` (internal certificate
  authority), or `local` (authority of Caddy, for a trial). A value that does not exist stops the proxy: it does not fall back to another certificate.
- The proxy overwrites `X-Forwarded-Proto` and `X-Forwarded-For`. Django trusts them because `web`
  can only be reached through the proxy.
- Networks: `front` (proxy, `web`), `back` (`web`, `migrate`, `db`), `worker-db` (`worker`, `db`) and
  `egress` (`worker`, to the monitored servers and the Internet). The worker cannot reach `web`
  directly, which would let it forge the headers of the proxy. Like any other machine, it can still
  reach the published ports 80 and 443.
- `DNS_SEARCH` optionally adds a domain to short server names in `web` and `worker`. The database is addressed as
  `db.`, with a final dot, so that this domain is never applied to it.
- Caddy data is stored in a volume, so certificates survive a restart.
- Installation-level configuration uses environment variables; `.env` is never committed.
- Back up the database and, separately, the encryption key: see [backup.md](backup.md). `deploy/restore.sh` reads the file in another
  database, then exchanges their names: a wrong file changes nothing, and the former database is kept. `check_secrets` then tells if the key is
  the right one. The CI restores a backup before each merge that changes more than the documentation.
- **Containers**: read-only, without any capability, `no-new-privileges`, and limits of memory and processes. `db` is never `root`. `proxy` is, with two capabilities only: the ports under 1024, and reading `server.key`, that only its
  owner can read. They write in their volumes: `db-data`, `caddy-data`, `web-tmp` for the exports, `worker-tmp` for the downloads, on the disk of Docker, whose free space is checked before an import. The image of the application has neither `pip` nor `uv`.
  Measured during the complete import of the NVD (456,000 CVEs) with the other sources: 788 MB for `worker` (limit 2 GB), 258 MB for `web` (1 GB), 21 MB for `proxy` (512 MB). `db` uses up to its limit (2 GB) for its cache, that it gives back: 40 MB cannot be. **Limit**: measured with 8 threads and few servers, not with the 50 threads that can be chosen. The limits stop one program that runs away; together they are more than the 4 GB of the smallest machine.
- `/health/` checks the application and its database. The age of the worker's last heartbeat is
  shown in the interface.

### Roles of the database
| Role | Used by | Rights |
|---|---|---|
| `lifecycleguard` | `migrate`, and the scripts of `deploy/` inside the container `db` | Administration: it created the database. Its password is `DB_PASSWORD` |
| `lifecycleguard_app` | `web` and `worker` | Reads and writes the rows of the current database. No table to create, change or empty at once, no role, no file, no program, no other database. Its password is `APP_DB_PASSWORD` |
| `lifecycleguard_backup` | `pg_dump`, run by `worker` for the backups | Reads everything in the current database, and writes nothing. Its password is `BACKUP_DB_PASSWORD`. Closed when it is empty |

`grant_access` runs in `migrate` after each migration: it creates the role, takes back every right, then gives the exact ones. So a new table, a restored database or a role that a person
changed is right at the next start: its groups, its own settings and its rights on `public`. **Limit**: rights that an administrator of the database gives on another schema stay. It refuses twice the same password. The former databases, kept by the scripts, are closed to the application.
`django_migrations` can only be read. **Limit**: the application still reads and writes all its own data, the audit log included.

A backup contains no right (`--no-acl`): it can be restored on a machine where this role does not exist yet. After `--back`, and after an update that failed, the roles lose their rights and can no longer connect, unless the
former version uses them. `deploy/data-test.sh <former version>` follows fictional data through an update without the password, one that fails, one that succeeds, the restorations of both backups on
the same machine and on an empty one, and the return. It is run by hand, before a version: about 5 minutes.

### State of the system
The page of the admins reads what the other applications already keep: nothing is contacted when it opens. The levels are pure functions of
`system/rules.py`. What was never done, or cannot be read, is *unknown* or *never imported*: only a recent success is good.
A failure after the last success is a warning, also when the worker stopped or met an error that the importer did not expect: the jobs say it. When every
server is suspended, or when the age of the backup is not checked, the state is *unknown*.

### Backups
- `deploy/backup.sh` calls `record_backup` in the container `web` once the file is complete: its name without the folder, its size and its version are kept. The backup is still good when this fails, and the script says so.
- **The job** (`system/dumper.py`) runs `pg_dump` then `pg_restore` in `worker`, without a shell, with an account that only reads. No large object is read (`--no-large-objects`): the application has none, `grant_access` takes from every role the right to create one, and one that this account cannot read would stop every backup. The file is created with the rights 600 under a name in `.partial`, written, read again completely, then renamed. A
  file that has its name is therefore complete, also when the worker stops just after: the next check records it.
- **The folder** (`system/folders.py`) is opened one level at a time, without following a link, and everything is done from this open folder. Replacing it by a link meanwhile changes nothing. The interface only gives up to three names.
- `web` has neither the folder nor the password: it displays what the worker wrote in the database. The worker looks at the folder every 10 minutes. When it cannot, the presence of the files is *not known*, never "deleted". A file that nobody recorded is
  *not checked*: it is never the last good backup.
- **Rotation**: only the backups made by the job, only after a new one succeeded, and this one is always kept.
- **What it cannot do**: a backup of more than 4 minutes is stopped, because a job lasts 5 minutes at most. The program `pg_dump` comes from Debian: its major version must be at least the one of the image of `db`: `pg_dump` refuses a more recent server, and `deploy/data-test.sh` makes a real backup.
- **Restore**: `deploy/restore.sh` prepares the data in another database, migrations and secrets included, before it asks for the confirmation. The application has no way to start it.
  The file is untrusted until then: `pg_restore`, the checks and the migrations use the role `lifecycleguard_restore`, created for this restore, without any right but on this copy. Its
  password is random, and it can no longer connect after a refusal. `check_backup` comes first and refuses what could run by itself later, with the rights of the administration
  (`system/foreign_code.py`: function, trigger, view, rule, expression that calls something…): only what is known to be harmless is accepted. A migration that creates one of these objects must
  change this list. After the confirmation, the tables are given to `lifecycleguard`, and the role is deleted. The sessions of the backup are deleted; its tokens and accounts that would get an access back are listed before the question.

### Updates
- **To know**: a job of the worker reads the tags of the official repository on `api.github.com`. The address is a constant of the code, without token, and no redirect is followed. Nothing is checked before an admin asks for it or enables
  the schedule. A failed or old check is *unknown*, never "up to date"; a more recent version that was found stays true. The signature is not checked here: this page only says that a version seems to exist.
- **To install**: `deploy/update.sh`, on the machine. The application has no access to Docker: whoever controls it would control the machine.
- **Signature**: the script takes the tags from the same constant address, and only installs one that is signed with SSH by a key of `deploy/release-keys` **of the installed version**. The name that is inside the signed tag must be the
  one asked for, and the code must say the same version: a former version cannot come back under a newer name. The published tags are kept apart (`refs/published/`) and pruned: a version that the project withdrew is not proposed any more, and a tag of the machine changes nothing. Signatures of another kind are refused, because git would compare them with the keys of the account. An older version is refused. See [Key of the versions](release-key.md).
- **To go back**: the database is copied beside itself while the application is stopped, and the image is kept. Going back exchanges two names: it is
  fast, and does not depend on the backup, which is made too.
- **Versions**: `system/releases.py` for the application, `sort -V` for the script. In both, `1.0.0-rc2` comes before `1.0.0`, and `rc10` after `rc2`.
- **Tried by** `deploy/update-test.sh`, in a temporary stack with its own name, image and ports: an update, a migration that fails, a build
  that fails, and a return.

## 7. Continuous integration

GitHub Actions, on every pull request, and by hand on the commit of a version before its tag. A pull request starts as a draft: only `checks` runs. The others run once,
when it is marked ready, on a branch that contains the last commit of `main`: what is merged is then exactly what was tested.

| Job | Content |
|---|---|
| `checks` | Search of the whole history for secrets, and of `uv.lock` for known vulnerabilities: in every case, and every Monday. ruff (rules and formatting), missing migrations, Django deployment checks. The other jobs wait for it, and do not run when it fails: a vulnerability that was just published stops everything until it is treated. On Monday, `image` runs in any case |
| `test` | pytest against a PostgreSQL service. Not for a draft |
| `browser` | the tests of `tests/browser` in Chromium, with Playwright |
| `image` | Image build, Compose startup, `/health/` called over HTTPS, a backup and its restore, then the known CVEs of the three images: every Monday too |
| `update` | `deploy/update-test.sh`: an update between two versions made for the test, failures, and return |

`browser`, `image` and `update` run neither for a draft nor for a change that only has Markdown files of the root or of `docs/` (`.github/scope.sh`).

The workflow token is read-only. The actions are named by their commit, and the images of the installation and of the CI by their digest: a tag
that is moved changes nothing. Dependabot proposes the new ones each week, with those of Python. The tools of the CI that are images are in
`.github/tools/compose.yaml`, because Dependabot does not read the images of a workflow. So **its pull request for PostgreSQL fails until the new
line is copied by hand in the two services of `ci.yml`**: a test compares them. **Limits**: a digest says that the image did not change, not that its author is honest. And a
correction of Python, Debian, PostgreSQL or Caddy only reaches an installation with a new version of LifecycleGuard, even when the images are built again. CI publishes nothing in the first release.

### CVEs of the images
`.github/scan-images.sh` gives the three images to Grype, whose database comes from its publisher. Grype has neither the socket of Docker nor the repository. It only contacts `grype.anchore.io`, for its database: its check of a new version is disabled.
Every site that the application, the build, the CI and the tools contact is in [Network flows](../README.md#network-flows).
`.github/scan_images.py` reads its answers, and can be run on any machine.

- A **critical or high CVE** stops the CI when a fix is published, and when nobody says if one exists. A severity that is not known counts as high. The images are corrected by their publishers: Dependabot proposes the new ones, and the next
  build takes them.
- An **exception** (`.github/image-cves.toml`) names an image, packages and CVEs, with what was studied and an end date, 120 days at most. After it, the CI fails again.
- One that has **no fix yet, according to its publisher**, is displayed in full, and stops nothing. The lower ones are counted.
- **Limit**: a system too recent for the database of Grype can give no result without any alert. Compare the numbers of the run with those of the run before when the base image changes.
- An image that Grype does not recognize, or whose system is at its end of life, a database that is not up to date or a scan that fails stops the CI: it is not "0 CVE".

**Studied on 2026-12-29.** Caddy 2.11.9 and PostgreSQL 17.12 were the last images published. 51 results have a fix that these images do not have yet, and 16 more an unknown one: 15 of `curl`, that Alpine had not corrected on this day, and one of
`go-jose`. On 2026-12-30, two more CVEs: `CVE-2026-120664` of OpenSSL, that has a fix (4 results), and `CVE-2026-157324` of the web server of BusyBox, that has none (6 results). One
can be reached from the network: `CVE-2026-97044`, where a very long name in the TLS handshake costs processor time to the proxy. It reads and
changes nothing. For the others, the reading of the source found no way to reach them from the network: programs or functions that are not used, or
that only read the configuration. **Limits**: the reading of the source shows what is called, it is not a
proof. Grype does not recognize `gosu`, compiled with Go 1.24.6 in the image of PostgreSQL: its CVEs are **not known**, and each run says so. They were not studied one by one. It only starts the database, reads
nothing from outside and does not use the network.

### Tests in a browser
`tests/browser` opens the application in Chromium, with the SSH server and the fictional files of the other tests. `pytest` alone does
not run them.

- A request to another machine is refused, and the test fails. So is anything that the browser reports, such as a refused style.
- The clock starts on the day of the fictional data and goes on. The session cookies have no date, because the clock of the browser is
  the real one.
- `test_pages.py` opens every page of the permission table for each role: a new page is covered, or the
  test fails. Its data must also display each kind of table.
- **Not covered**: Firefox, Safari, a real phone, a real screen reader, real servers, real imports, and the worker as another process:
  the test runs its jobs itself.

## 8. External data

| Source | Use | To do |
|---|---|---|
| endoflife.date | Release cycles (MIT license) | Done: credit in the README and interface |
| Debian security tracker | CVEs of Debian packages | Done: credit in the README and interface |
| OSV (Red Hat, Rocky Linux, AlmaLinux) | CVEs of their packages | Done: credit in the README and interface |
| NVD | Other CVEs, CVSS | Done: notice in the README and interface |
| EPSS (FIRST) | Exploitation probability | Done: credit in the README and interface |

The terms of each source, read again on 2026-12-29, are in [THIRD_PARTY.md](../THIRD_PARTY.md). `tests/test_third_party.py` fails when a package, an image, an
action or a source is added without being cited there.

## 9. Notifications

### Webhooks
`notify/sender.py` sends the messages, in a job of the worker. It is alone to do it, and uses `config_store/internet.py`, like the imports.

- **Message**: a text or a JSON document, with variables such as `{{ title }}`. In JSON, the template is read first, then the values fill its
  texts: a value can never add a field.
- **Secrets**: the address, the headers and a secret that can be placed in the message are encrypted. The host and the port are stored beside them,
  to be displayed and to know if the site changes. The answer of the site is never read nor displayed: only its status.
- **`Delivery`** is the queue, with the result of each message. Its state is written before the sending:
  - *not sent*: the connection failed, or the site answered 429 or 503. It is tried again after 1, 5 and 30 minutes, 2 and 6 hours;
  - *refused*: another status, or a redirect. A new try would give the same answer;
  - *perhaps received*: the connection was cut after the beginning of the request, the site answered another 5xx, or the worker stopped. It is never sent again alone.
- A test message is tried once, even when the contact point is disabled.
- **Where it can go** (`config_store/addresses.py`): the name is read once, all its addresses are checked, then the connection is made to one of them. A name whose
  answer changes meanwhile does not go around the check. Refused: loopback, link-local, multicast, `0.0.0.0/8`, and the IPv6 forms of IPv4 (mapped, translated, 6to4, Teredo, NAT64).
  With `REFUSE_OWN_NETWORKS`, that `compose.yaml` sets, the networks that a container reaches without a gateway are refused too: the rest of the stack, and the machine
  through them. So are the networks of `host.docker.internal` and `gateway.docker.internal`: with Docker Desktop, they lead to the machine through a gateway, also to what only listens on its `127.0.0.1`. These names are only asked for when the site has a private address, and without an answer of the name server the sending waits: it is not known. If your internal site is a container, do not put it on a network of the stack: publish its port. The same check is made
  when the address is saved: `web` then asks for the name, and a name that it does not know is accepted, because the worker may know it.
- `web` and `worker` are not on the same networks, and each one only knows its own: `web` refuses those of `web` and of the database when the address is saved, `worker` its own at
  each sending. Tried with real containers: Docker does not let one reach a container of another network.
- A name that leads to a refused address is tried again, like a site that is busy: its answer can be wrong for a moment. An address written in its place is not.
- **Limits**: with an outbound proxy, only an address written in the place of the name is checked, against the loopback and the reserved ranges, since the proxy is
  elsewhere and reads the names. It must refuse its own machine itself. Without a proxy, the machine can still be reached through its address on your
  network, where only what it opens to this network answers, like any internal site, or through the gateway of a network that `worker` does not know, when a name changes after it was saved.
- An internal site is accepted: only an admin can add a contact point, its certificate must be valid, and nothing of the answer is displayed.

### Notifications
`notify/watch.py` compares the state of the fleet with what each notification already told, in the same job, before the sending.

- **When**: 5 minutes at least after the last time, if a job has finished since, and every hour in any case, because a date can pass without any job. A
  notification with a chosen time waits for it (`next_at`): all that is new since its last look is then told.
- **What is known** (`Known`): one row for each notification and thing, with the servers and the level already told. It is saved in the same transaction as
  the message: never one without the other. The rules are in `notify/events.py`.
- **Nothing is sent about the present** when a rule is saved: it is recorded in the transaction that saves the rules (`watch.change`), after
  what was new was told with the former rules. Nothing can come between the two. A CVE below the threshold is not recorded:
  it is new when its score arrives. The title, the text, the time and the grouping are not rules: they change nothing in what is new.
- **Changes** are read since the last look of the notification, with one day more: a worker that was stopped loses nothing.
- **Certain changes**: a collection writes in each installation if its start or its end is certain (`start_is_unsure`, `end_is_unsure`). It is not when the
  detectors of the component, or what hides it, changed since the last collection that determined this component: the software was perhaps there before. It is not either when it was
  never determined on this server, and when it appears or disappears with the component that hides it, while its detector still finds it. Nobody
  is told. `Component.detection_changed_at` has the date, written by signals of `catalog`, for the pages and for the files of the catalog. The history still shows these changes.
  **Limit**: what really happens to a software between a change of its detector and the next collection, installed, updated or removed, is not told.
- **First collection**: one line for the server, not one for each software, whatever was changed in the catalog before. The jobs say if it is the first one, because deleting a component deletes its history.
- **Groups**: 20 messages at most for a notification at one time, the last one has all that is left.
- **Texts**: the title and the text accept variables. A value that comes from a server never becomes a variable, and loses its control characters, and what a chat reads as a
  mention or a link.
- **Links**: the path is saved with the message, and the address (`LinkAddress`, or `SITE_HOST`) is added when it is sent. Neither comes from a request.
- **Silence is not good news**: servers that are not collected and data that is too old are templates too.
- The messages are kept for 90 days.

## 10. API
The addresses are in [api.md](api.md).

- **Tokens** belong to an application, not to a person: the departure of somebody stops nothing. Each one has a role, viewer or manager, and a last day,
  two years away at most, and its tags: without any, every answer is 403. Those of the supervision are apart: see below. An admin creates and revokes them, and can change their tags.
- A token has 256 random bits. Only its SHA-256 hash is stored: a slow hash protects a password that can be guessed, which this is not.
- **The session is ignored**: no cookie gives a right in the API, so another site cannot use the browser of a person. This is why the CSRF check is not needed.
- `api/access.py` declares the role of each page. The tests try each one without a token, with a wrong, revoked and expired one, and with each role.
- **Supervision** (OPS-5): one address, and its own kind of token, which opens nothing else and sees no server. A tool that watches the
  application then never holds a token that reads the servers. The checks (worker, imports, data, and backups when they are scheduled) read the rows of the page of the state, with pure functions of
  `system/rules.py`: the two cannot disagree. "Unknown" is a failure for the tool, code 503: a new installation is not a healthy one. A database that does
  not answer gives 503 too, and the cause is only in the logs.
- The answers come from `Fleet` and `Places`, as the pages. An invalid filter is an error here: the page displays it, an application would take
  the whole list for the filtered one.
- `is_complete` is false for the systems of the Red Hat family, whose database does not publish the CVEs without a fix.
- The first four characters of a token are kept and displayed, to recognize it: 232 random bits are left.
- **Search** (API-5, `api/search.py`): the rows of a CVE are those of its page, and a test compares them. `not_checked` has one row for each
  software, for all the visible servers: a CVE that is not found can still concern them. A server where nothing was found makes the answer incomplete too. A search by software also gives the ones that the last collection
  could not determine. One that no visible server has is a 404, or is not in the list. Without any result, `is_complete` is false: the software is
  perhaps not in the catalog, and nobody looks for it.
- Django REST framework is not used: ten pages that read objects do not need it.
